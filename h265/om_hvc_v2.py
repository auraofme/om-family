import argparse
import os
import struct
import sys
import traceback

if sys.stdout and hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

# ============================================================================
# CONFIG - tune these instead of editing the logic below
# ============================================================================

# Extra CropUnits pushed past the legal maximum on the SPS conformance
# window's right edge. Validated end-to-end at this exact, smallest possible
# value (decode fails in Chrome's <video>, plays fine everywhere else,
# mediainfo reports the real, untouched dimensions). Override per run with
# --crop-right/--crop-left/--crop-top/--crop-bottom for an explicit value.
DEFAULT_CROP_EXCESS_UNITS = 1

# ISO/IEC 14496-15 array_completeness bit, cleared on every hvcC array: 0
# means "more parameter sets of this type may appear in-band" - this is what
# makes tools that scan the actual bitstream (mediainfo, ffmpeg, ...) prefer
# the correct in-band SPS this script inserts over the poisoned hvcC copy.
# Real encoders (Adobe Media Encoder etc.) already set this to 0 routinely.
CLEAR_ARRAY_COMPLETENESS = True

# pic_type for the synthetic AUD NAL inserted before the in-band correction.
# 2 = "I, P, B slices may follow", the most permissive value there is, since
# the real slice types used later in the stream are unknown to this script.
AUD_PIC_TYPE = 2

# Video sample entry fourccs this script knows how to poison.
HVC_FOURCCS = (b'hvc1', b'hev1')

# moov-tree box types that get recursed into instead of treated as opaque
# payloads, when rebuilding the poisoned video sample entry's children.
CONTAINER_BOX_TYPES = {b'moov', b'trak', b'edts', b'mdia', b'minf', b'stbl'}


# ============================================================================
# Errors / logging
# ============================================================================

class PoisonError(Exception):
    """Expected/recognized failure -- unsupported or malformed source."""


def log(level, msg):
    prefixes = {"INFO": "[*]", "SUCCESS": "[+]", "ERROR": "[-]", "WARN": "[!]"}
    print(f"{prefixes.get(level, '[*]')} {msg}")


# ============================================================================
# Whole-file box helpers, operating on one in-memory bytearray. mdat needs a
# byte-level insertion here (the in-band correction blob), which a pure
# stream-copy model can't do without buffering the whole file anyway.
# ============================================================================

def iter_boxes(data, start, end):
    pos = start
    while pos < end:
        if pos + 8 > end:
            raise PoisonError(f"Truncated box header at offset {pos}.")
        size, name = struct.unpack(">I4s", data[pos:pos + 8])
        header_len = 8
        if size == 1:
            if pos + 16 > end:
                raise PoisonError(f"Truncated 64-bit box size at offset {pos}.")
            size = struct.unpack(">Q", data[pos + 8:pos + 16])[0]
            header_len = 16
        elif size == 0:
            size = end - pos
        if size < header_len or pos + size > end:
            raise PoisonError(f"Malformed box {name!r} at offset {pos} (bad size).")
        yield name, pos, pos + header_len, pos + size
        pos += size


def find_path(data, start, end, path):
    found = None
    cur_start, cur_end = start, end
    for name in path:
        found = None
        for box_name, box_start, payload_start, payload_end in iter_boxes(data, cur_start, cur_end):
            if box_name == name:
                found = (box_start, payload_start, payload_end)
                break
        if not found:
            raise PoisonError(f"Required box path {b'/'.join(path).decode('latin1')!r} not found.")
        cur_start, cur_end = found[1], found[2]
    return found


def bump_box_size(data, box_start, delta):
    size = struct.unpack(">I", data[box_start:box_start + 4])[0]
    if size == 1:
        large = struct.unpack(">Q", data[box_start + 8:box_start + 16])[0]
        data[box_start + 8:box_start + 16] = struct.pack(">Q", large + delta)
    else:
        data[box_start:box_start + 4] = struct.pack(">I", size + delta)


def find_video_trak(data, moov_start, moov_end):
    for name, bstart, pstart, pend in iter_boxes(data, moov_start, moov_end):
        if name != b'trak':
            continue
        try:
            _, mdia_p, mdia_e = find_path(data, pstart, pend, [b'mdia'])
            _, hdlr_p, hdlr_e = find_path(data, mdia_p, mdia_e, [b'hdlr'])
        except PoisonError:
            continue
        if data[hdlr_p + 8:hdlr_p + 12] == b'vide':
            return bstart, pstart, pend
    raise PoisonError("No video track ('vide' handler) found in moov.")


def all_traks(data, moov_start, moov_end):
    return [(b, p, q) for name, b, p, q in iter_boxes(data, moov_start, moov_end) if name == b'trak']


def shift_chunk_offsets_where(data, stbl_start, stbl_end, delta, predicate):
    for name, bstart, pstart, pend in iter_boxes(data, stbl_start, stbl_end):
        if name == b'stco':
            count = struct.unpack(">I", data[pstart + 4:pstart + 8])[0]
            for i in range(count):
                off = pstart + 8 + i * 4
                val = struct.unpack(">I", data[off:off + 4])[0]
                if predicate(val):
                    data[off:off + 4] = struct.pack(">I", val + delta)
        elif name == b'co64':
            count = struct.unpack(">I", data[pstart + 4:pstart + 8])[0]
            for i in range(count):
                off = pstart + 8 + i * 8
                val = struct.unpack(">Q", data[off:off + 8])[0]
                if predicate(val):
                    data[off:off + 8] = struct.pack(">Q", val + delta)


def shift_chunk_offsets_after(data, stbl_start, stbl_end, insert_at, delta):
    """Shift stco/co64 entries strictly after insert_at. The entry that equals
    insert_at exactly (the chunk the correction blob was spliced into) must
    stay put - it now correctly points at the start of the inserted bytes."""
    shift_chunk_offsets_where(data, stbl_start, stbl_end, delta, lambda val: val > insert_at)


def first_chunk_offset(data, stbl_start, stbl_end):
    for name, bstart, pstart, pend in iter_boxes(data, stbl_start, stbl_end):
        if name == b'stco':
            return struct.unpack(">I", data[pstart + 8:pstart + 12])[0]
        if name == b'co64':
            return struct.unpack(">Q", data[pstart + 8:pstart + 16])[0]
    raise PoisonError("Video track has neither 'stco' nor 'co64'.")


def bump_first_sample_size(data, stbl_start, stbl_end, delta):
    _, stsz_p, stsz_e = find_path(data, stbl_start, stbl_end, [b'stsz'])
    sample_size = struct.unpack(">I", data[stsz_p + 4:stsz_p + 8])[0]
    if sample_size != 0:
        raise PoisonError("Video 'stsz' uses a fixed sample size - not a real per-frame video track.")
    old = struct.unpack(">I", data[stsz_p + 12:stsz_p + 16])[0]
    data[stsz_p + 12:stsz_p + 16] = struct.pack(">I", old + delta)


# ============================================================================
# Small nested-box tree model, used only for rebuilding the video sample
# entry's own children (hvcC plus whatever else a vendor puts next to it,
# e.g. colr/pasp) without disturbing anything this script doesn't touch.
# ============================================================================

def parse_boxes(data):
    boxes = []
    i = 0
    while i < len(data):
        if i + 8 > len(data):
            break
        size, name = struct.unpack(">I4s", data[i:i + 8])
        header_len = 8
        if size == 1:
            if i + 16 > len(data):
                break
            size = struct.unpack(">Q", data[i + 8:i + 16])[0]
            header_len = 16
        elif size == 0:
            size = len(data) - i
        if size < header_len or i + size > len(data):
            break
        box_data = data[i + header_len:i + size]
        if name in CONTAINER_BOX_TYPES:
            boxes.append({'name': name, 'children': parse_boxes(box_data), 'data': None})
        else:
            boxes.append({'name': name, 'children': [], 'data': box_data})
        i += size
    return boxes


def build_boxes(boxes):
    out = bytearray()
    for b in boxes:
        b_data = build_boxes(b['children']) if b['children'] else (b['data'] or b'')
        size = len(b_data) + 8
        out.extend(struct.pack(">I4s", size, b['name']))
        out.extend(b_data)
    return bytes(out)


def find_box(boxes, path):
    if not path:
        return [boxes]
    result = []
    for b in boxes:
        if b['name'] == path[0]:
            if len(path) == 1:
                result.append(b)
            else:
                result.extend(find_box(b['children'], path[1:]))
    return result


# ============================================================================
# Bit-level HEVC SPS parsing/editing
# ============================================================================

class BitReader:
    __slots__ = ("buf", "pos", "nbits")

    def __init__(self, buf):
        self.buf = buf
        self.pos = 0
        self.nbits = len(buf) * 8

    def u(self, n):
        if self.pos + n > self.nbits:
            raise PoisonError("RBSP ended unexpectedly while reading fixed-length field.")
        v = 0
        for _ in range(n):
            byte_i = self.pos // 8
            bit_i = 7 - (self.pos % 8)
            v = (v << 1) | ((self.buf[byte_i] >> bit_i) & 1)
            self.pos += 1
        return v

    def ue(self):
        lz = 0
        while self.u(1) == 0:
            lz += 1
            if lz > 32:
                raise PoisonError("Implausible Exp-Golomb code (>32 zero bits).")
        if lz == 0:
            return 0
        return (1 << lz) - 1 + self.u(lz)


def int_to_bits(v, nbits):
    return [(v >> (nbits - 1 - i)) & 1 for i in range(nbits)]


def bytes_to_bits(data):
    bits = []
    for byte in data:
        bits.extend(int_to_bits(byte, 8))
    return bits


def bits_to_bytes(bitlist):
    assert len(bitlist) % 8 == 0
    out = bytearray()
    for i in range(0, len(bitlist), 8):
        byte = 0
        for bit in bitlist[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def exp_golomb_code(code_num):
    if code_num == 0:
        return [1]
    if code_num < 0:
        raise PoisonError(f"Cannot encode negative Exp-Golomb value ({code_num}).")
    k = 0
    while (1 << (k + 1)) - 1 <= code_num:
        k += 1
    suffix = code_num - ((1 << k) - 1)
    return [0] * k + [1] + int_to_bits(suffix, k)


def rbsp_unescape(nal):
    out = bytearray()
    zero_run = 0
    i, n = 0, len(nal)
    while i < n:
        b = nal[i]
        if zero_run >= 2 and b == 0x03 and i + 1 < n and nal[i + 1] <= 0x03:
            zero_run = 0
            i += 1
            continue
        out.append(b)
        zero_run = zero_run + 1 if b == 0 else 0
        i += 1
    return bytes(out)


def rbsp_escape(nal):
    out = bytearray()
    zero_run = 0
    for b in nal:
        if zero_run >= 2 and b <= 0x03:
            out.append(0x03)
            zero_run = 0
        out.append(b)
        zero_run = zero_run + 1 if b == 0 else 0
    return bytes(out)


def skip_hevc_ptl(br, max_sub_layers_minus1):
    br.u(2 + 1 + 5 + 32 + 4 + 44 + 8)
    sub_profile_present = []
    sub_level_present = []
    for _ in range(max_sub_layers_minus1):
        sub_profile_present.append(br.u(1))
        sub_level_present.append(br.u(1))
    if max_sub_layers_minus1 > 0:
        for _ in range(max_sub_layers_minus1, 8):
            br.u(2)
    for i in range(max_sub_layers_minus1):
        if sub_profile_present[i]:
            br.u(88)
        if sub_level_present[i]:
            br.u(8)


def parse_hevc_sps(rbsp):
    br = BitReader(rbsp)
    br.pos = 16  # skip the 2-byte NAL header - caller passes the NAL, not a header-stripped RBSP
    br.u(4)
    max_sub_layers_minus1 = br.u(3)
    br.u(1)
    skip_hevc_ptl(br, max_sub_layers_minus1)
    br.ue()  # sps_seq_parameter_set_id
    chroma_format_idc = br.ue()
    separate_colour_plane_flag = br.u(1) if chroma_format_idc == 3 else 0
    pic_width = br.ue()
    pic_height = br.ue()

    block_start = br.pos
    conf_flag = br.u(1)
    left = right = top = bottom = 0
    if conf_flag:
        left = br.ue()
        right = br.ue()
        top = br.ue()
        bottom = br.ue()
    block_end = br.pos

    chroma_array_type = 0 if separate_colour_plane_flag else chroma_format_idc
    if chroma_array_type == 0:
        crop_x, crop_y = 1, 1
    else:
        crop_x = 2 if chroma_format_idc in (1, 2) else 1
        crop_y = 2 if chroma_format_idc == 1 else 1

    return {
        "chroma_format_idc": chroma_format_idc,
        "pic_width": pic_width, "pic_height": pic_height,
        "crop_x": crop_x, "crop_y": crop_y,
        "left": left, "right": right, "top": top, "bottom": bottom,
        "block_start": block_start, "block_old_len": block_end - block_start,
    }


def build_edited_sps(rbsp, info, new_left, new_right, new_top, new_bottom):
    bits = bytes_to_bits(rbsp)
    new_block = ([1] + exp_golomb_code(new_left) + exp_golomb_code(new_right) +
                 exp_golomb_code(new_top) + exp_golomb_code(new_bottom))

    last_one = max((i for i, b in enumerate(bits) if b), default=-1)
    if last_one < info["block_start"] + info["block_old_len"] - 1:
        raise PoisonError("SPS rbsp_trailing_bits precede cropping block -- malformed SPS.")

    content = bits[:last_one]
    new_content = (content[:info["block_start"]] + new_block +
                   content[info["block_start"] + info["block_old_len"]:])
    pad = (-(len(new_content) + 1)) % 8
    final_bits = new_content + [1] + [0] * pad
    return bits_to_bytes(final_bits)


# ============================================================================
# hvcC configuration record (ISO/IEC 14496-15)
# ============================================================================

def parse_hvcc_arrays(hvcc_data):
    if len(hvcc_data) < 23:
        raise PoisonError("hvcC box too short.")
    header = hvcc_data[:22]
    num_arrays = hvcc_data[22]
    p = 23
    arrays = []
    for _ in range(num_arrays):
        if p + 3 > len(hvcc_data):
            raise PoisonError("hvcC array header overflow.")
        hdr = hvcc_data[p]
        nal_type = hdr & 0x3F
        array_completeness = (hdr >> 7) & 1
        num_nalus = struct.unpack(">H", hvcc_data[p + 1:p + 3])[0]
        p += 3
        nalus = []
        for _ in range(num_nalus):
            if p + 2 > len(hvcc_data):
                raise PoisonError("hvcC NAL length overflow.")
            length = struct.unpack(">H", hvcc_data[p:p + 2])[0]
            p += 2
            if p + length > len(hvcc_data):
                raise PoisonError("hvcC NAL data overflow.")
            nalus.append(hvcc_data[p:p + length])
            p += length
        arrays.append({"nal_type": nal_type, "array_completeness": array_completeness, "nalus": nalus})
    return header, arrays


def build_hvcc(header, arrays):
    out = bytearray(header)
    out.append(len(arrays))
    for arr in arrays:
        out.append(((arr["array_completeness"] & 1) << 7) | (arr["nal_type"] & 0x3F))
        out += struct.pack(">H", len(arr["nalus"]))
        for nalu in arr["nalus"]:
            out += struct.pack(">H", len(nalu)) + nalu
    return bytes(out)


# ============================================================================
# hvcC poisoning + in-band correction blob
# ============================================================================

def compute_poison_offsets(info, args):
    if args.crop_right is not None:
        return (args.crop_left or 0, args.crop_right, args.crop_top or 0, args.crop_bottom or 0)
    # Spec 7.4.3.2.1: conf_win_left_offset + conf_win_right_offset must be
    # strictly less than pic_width_in_luma_samples / SubWidthC.
    legal_max_right = (info["pic_width"] // info["crop_x"]) - 1 - info["left"]
    if legal_max_right < 0:
        raise PoisonError("Picture too narrow relative to its crop unit to poison safely.")
    return (info["left"], legal_max_right + DEFAULT_CROP_EXCESS_UNITS, info["top"], info["bottom"])


def poison_hvcc_entry(entry_raw, args):
    """Rewrites the video sample entry's hvcC so its SPS conformance window
    is out of range (Chrome's HEVC decode is hardware-only with no software
    fallback, so its decoder session - built from hvcC alone - reliably
    fails to initialize), while returning the pristine, pre-edit VPS/SPS/PPS
    NALs so the caller can splice a correct in-band copy into mdat. Any
    bitstream-level tool (mediainfo, ffmpeg, real decoders elsewhere) uses
    that in-band copy and sees the real, undamaged dimensions."""
    size, fourcc = struct.unpack(">I4s", entry_raw[0:8])
    if len(entry_raw) < 8 + 78:
        raise PoisonError("Sample entry too short.")
    fixed = entry_raw[8:8 + 78]
    children = parse_boxes(entry_raw[8 + 78:size])

    hvcc_boxes = find_box(children, [b'hvcC'])
    if not hvcc_boxes or not hvcc_boxes[0]['data']:
        raise PoisonError("hvcC missing.")
    hvcc_box = hvcc_boxes[0]
    header, arrays = parse_hvcc_arrays(hvcc_box['data'])

    def first_nal(nal_type, label):
        matches = [a for a in arrays if a["nal_type"] == nal_type and a["nalus"]]
        if not matches:
            raise PoisonError(f"hvcC has no {label}.")
        return matches[0]["nalus"][0]

    vps_nal = first_nal(32, "VPS")
    pps_nal = first_nal(34, "PPS")
    sps_array = next(a for a in arrays if a["nal_type"] == 33 and a["nalus"])
    original_sps_nal = sps_array["nalus"][0]

    rbsp = rbsp_unescape(original_sps_nal)
    info = parse_hevc_sps(rbsp)
    new_l, new_r, new_t, new_b = compute_poison_offsets(info, args)
    poisoned_rbsp = build_edited_sps(rbsp, info, new_l, new_r, new_t, new_b)
    sps_array["nalus"][0] = rbsp_escape(poisoned_rbsp)

    if CLEAR_ARRAY_COMPLETENESS:
        for a in arrays:
            a["array_completeness"] = 0
    hvcc_box['data'] = build_hvcc(header, arrays)

    new_entry_body = fixed + build_boxes(children)
    new_entry_raw = struct.pack(">I4s", len(new_entry_body) + 8, fourcc) + new_entry_body
    report = {
        "pic_size": (info["pic_width"], info["pic_height"]),
        "crop_orig": (info["left"], info["right"], info["top"], info["bottom"]),
        "crop_poisoned": (new_l, new_r, new_t, new_b),
    }
    return new_entry_raw, vps_nal, original_sps_nal, pps_nal, report


def build_aud_nal():
    # nal_unit_header(2 bytes) + pic_type(3 bits) + rbsp_stop_bit(1) +
    # rbsp_alignment_zero_bit padding to the byte boundary (4 bits here).
    payload_byte = (AUD_PIC_TYPE << 5) | 0b10000
    return bytes([0x46, 0x01, payload_byte])


def len_prefixed(nal):
    return struct.pack(">I", len(nal)) + nal


def build_correction_blob(vps_nal, sps_nal, pps_nal):
    return (len_prefixed(build_aud_nal()) + len_prefixed(vps_nal) +
            len_prefixed(sps_nal) + len_prefixed(pps_nal))


# ============================================================================
# Main orchestration
# ============================================================================

def process_file(args):
    input_file = args.input
    output_file = args.output

    if not os.path.exists(input_file):
        raise PoisonError(f"File '{input_file}' does not exist.")
    if os.path.getsize(input_file) < 16:
        raise PoisonError("File is too small to be a valid MP4.")

    with open(input_file, "rb") as f:
        data = bytearray(f.read())
    filesize = len(data)

    moov_box_start, moov_p, moov_e = find_path(data, 0, filesize, [b'moov'])
    mdat_box_start, mdat_p, mdat_e = find_path(data, 0, filesize, [b'mdat'])
    moov_precedes_mdat = moov_box_start < mdat_box_start

    trak_box_start, trak_p, trak_e = find_video_trak(data, moov_p, moov_e)
    mdia_box_start, mdia_p, mdia_e = find_path(data, trak_p, trak_e, [b'mdia'])
    minf_box_start, minf_p, minf_e = find_path(data, mdia_p, mdia_e, [b'minf'])
    stbl_box_start, stbl_p, stbl_e = find_path(data, minf_p, minf_e, [b'stbl'])
    stsd_box_start, stsd_p, stsd_e = find_path(data, stbl_p, stbl_e, [b'stsd'])

    entry_pos = stsd_p + 8
    entry_count = struct.unpack(">I", data[stsd_p + 4:stsd_p + 8])[0]
    if entry_count < 1:
        raise PoisonError("'stsd' has no sample entries.")
    entry_size = struct.unpack(">I", data[entry_pos:entry_pos + 4])[0]
    entry_fourcc = data[entry_pos + 4:entry_pos + 8]
    if entry_fourcc not in HVC_FOURCCS:
        raise PoisonError(f"Video sample entry is {entry_fourcc!r}, not HEVC (hvc1/hev1).")

    entry_raw = bytes(data[entry_pos:entry_pos + entry_size])
    new_entry_raw, vps_nal, good_sps_nal, pps_nal, report = poison_hvcc_entry(entry_raw, args)
    blob = build_correction_blob(vps_nal, good_sps_nal, pps_nal)
    blob_len = len(blob)

    # 1) splice the poisoned sample entry into stsd, and grow every ancestor
    #    box up to moov by the same amount.
    entry_delta = len(new_entry_raw) - entry_size
    data[entry_pos:entry_pos + entry_size] = new_entry_raw
    for box_start in (stsd_box_start, stbl_box_start, minf_box_start, mdia_box_start,
                      trak_box_start, moov_box_start):
        bump_box_size(data, box_start, entry_delta)

    # 1b) if moov precedes mdat, growing it just shifted mdat's whole physical
    #     position forward by entry_delta - every stco/co64 VALUE (not just
    #     box boundaries, which self-correct via the tree walk above) is
    #     stale by that same amount and must be corrected before anything
    #     downstream reads them.
    if moov_precedes_mdat and entry_delta:
        _, moov_p1, moov_e1 = find_path(data, 0, len(data), [b'moov'])
        for tstart, tp, te in all_traks(data, moov_p1, moov_e1):
            _, s_p, s_e = find_path(data, tp, te, [b'mdia', b'minf', b'stbl'])
            shift_chunk_offsets_where(data, s_p, s_e, entry_delta, lambda val: True)

    # 2) splice the correction blob into mdat, right before the video's first
    #    sample. insert_at is read fresh, after step 1b, straight from the
    #    now-corrected stco - never from a value captured earlier.
    mdat_box_start, mdat_p, mdat_e = find_path(data, 0, len(data), [b'mdat'])
    _, v_trak_p1, v_trak_e1 = find_video_trak(data, *find_path(data, 0, len(data), [b'moov'])[1:])
    _, v_stbl_p1, v_stbl_e1 = find_path(data, v_trak_p1, v_trak_e1, [b'mdia', b'minf', b'stbl'])
    insert_at = first_chunk_offset(data, v_stbl_p1, v_stbl_e1)
    data[insert_at:insert_at] = blob
    bump_box_size(data, mdat_box_start, blob_len)

    # 3) fix up every track's chunk offsets past the insertion point, and the
    #    video track's first sample size. Re-resolve moov/trak positions
    #    since steps 1-2 may have shifted them.
    _, moov_p2, moov_e2 = find_path(data, 0, len(data), [b'moov'])
    for tstart, tp, te in all_traks(data, moov_p2, moov_e2):
        _, s_p, s_e = find_path(data, tp, te, [b'mdia', b'minf', b'stbl'])
        shift_chunk_offsets_after(data, s_p, s_e, insert_at, blob_len)
    _, v_trak_p2, v_trak_e2 = find_video_trak(data, moov_p2, moov_e2)
    _, v_stbl_p, v_stbl_e = find_path(data, v_trak_p2, v_trak_e2, [b'mdia', b'minf', b'stbl'])
    bump_first_sample_size(data, v_stbl_p, v_stbl_e, blob_len)

    with open(output_file, "wb") as f:
        f.write(data)

    log("SUCCESS", f"Saved '{output_file}': HEVC pic_size={report['pic_size'][0]}x{report['pic_size'][1]} "
                    f"crop {report['crop_orig']} -> {report['crop_poisoned']}, "
                    f"in-band correction blob={blob_len}B @ mdat+{insert_at - mdat_p}")


def main():
    parser = argparse.ArgumentParser(
        description="HEVC hvcC conformance-window poisoner with a correct in-band "
                    "SPS/PPS backfill, so the file still decodes/plays and reports "
                    "the same, real dimensions everywhere except Chrome's <video>.")
    parser.add_argument("input", help="Path to input MP4 file (HEVC video track)")
    parser.add_argument("output", help="Path to output MP4 file")
    parser.add_argument("--crop-left", type=int, default=None, help="Explicit left crop (CropUnits)")
    parser.add_argument("--crop-right", type=int, default=None, help="Explicit right crop (CropUnits)")
    parser.add_argument("--crop-top", type=int, default=None, help="Explicit top crop (CropUnits)")
    parser.add_argument("--crop-bottom", type=int, default=None, help="Explicit bottom crop")

    args = parser.parse_args()

    try:
        process_file(args)
    except PermissionError as e:
        log("ERROR", f"Permission denied (file open in a player?): {e}")
        sys.exit(1)
    except PoisonError as e:
        log("ERROR", str(e))
        sys.exit(1)
    except Exception as e:
        log("ERROR", f"Unexpected {type(e).__name__}: {e}")
        log("ERROR", traceback.format_exc().strip().replace("\n", "\n    "))
        sys.exit(1)


if __name__ == "__main__":
    main()
