import argparse
import os
import struct
import sys
import traceback

# Фикс для вывода кириллических путей в консоль Windows
if sys.stdout and hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

CONTAINERS = [b'moov', b'trak', b'edts', b'mdia', b'minf', b'stbl']
HVCC_FOURCCS = (b'hvc1', b'hev1')
AVCC_FOURCCS = (b'avc1', b'avc3')
ALL_SUPPORTED_FOURCCS = HVCC_FOURCCS + AVCC_FOURCCS


class PoisonError(Exception):
    """Expected/recognized failure -- unsupported or malformed source."""


def log(level, msg):
    prefixes = {"INFO": "[*]", "SUCCESS": "[+]", "ERROR": "[-]", "WARN": "[!]"}
    print(f"{prefixes.get(level, '[*]')} {msg}")


# --------------------------------------------------------------------------
# Generic ISOBMFF box tree
# --------------------------------------------------------------------------

def get_top_boxes(file_path):
    """Stream-based top-level box parser that gracefully handles trailing garbage."""
    top_boxes = []
    file_size = os.path.getsize(file_path)
    with open(file_path, "rb") as f:
        while f.tell() < file_size:
            offset = f.tell()
            header = f.read(8)

            if len(header) < 8:
                top_boxes.append({'name': b'EOF ', 'offset': offset, 'size': file_size - offset})
                break

            size, name = struct.unpack(">I4s", header)

            if size == 1:
                if offset + 16 > file_size:
                    log("WARN", "Truncated 64-bit box header near EOF. Copying raw.")
                    top_boxes.append({'name': b'PAD ', 'offset': offset, 'size': file_size - offset})
                    break
                size = struct.unpack(">Q", f.read(8))[0]
            elif size == 0:
                size = file_size - offset

            if size < 8 or offset + size > file_size or name == b'\x00\x00\x00\x00':
                log("WARN", f"Found trailing zeroes/garbage at offset {offset}. Copying as-is.")
                top_boxes.append({'name': b'PAD ', 'offset': offset, 'size': file_size - offset})
                break

            top_boxes.append({'name': name, 'offset': offset, 'size': size})
            f.seek(offset + size)

    return top_boxes


def parse_boxes(data):
    boxes = []
    i = 0
    while i < len(data):
        if i + 8 > len(data): break
        size, name = struct.unpack(">I4s", data[i:i+8])
        header_len = 8
        if size == 1:
            if i + 16 > len(data): break
            size = struct.unpack(">Q", data[i+8:i+16])[0]
            header_len = 16
        elif size == 0:
            size = len(data) - i
        if size < header_len or i + size > len(data): break
        box_data = data[i+header_len:i+size]
        if name in CONTAINERS:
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
    if not path: return [boxes]
    result = []
    for b in boxes:
        if b['name'] == path[0]:
            if len(path) == 1: result.append(b)
            else: result.extend(find_box(b['children'], path[1:]))
    return result


def require_box(boxes, path):
    found = find_box(boxes, path)
    if not found:
        raise PoisonError(f"Required box path {b'/'.join(path).decode('latin1')!r} not found.")
    return found[0]


def walk(boxes, fn):
    for b in boxes:
        fn(b)
        if b['children']:
            walk(b['children'], fn)


def snapshot_chunk_offset_boxes(moov_boxes):
    snapshots = []
    def _visit(b):
        if b['name'] in (b'stco', b'co64'):
            is_co64 = (b['name'] == b'co64')
            fmt_char = "Q" if is_co64 else "I"
            entry_sz = 8 if is_co64 else 4
            data = b['data']
            if len(data) < 8:
                raise PoisonError(f"Malformed {b['name'].decode('latin1')} box (too short).")
            cnt = struct.unpack(">I", data[4:8])[0]
            if 8 + cnt * entry_sz > len(data):
                raise PoisonError(f"Malformed {b['name'].decode('latin1')} box (data is too short).")
            offsets = list(struct.unpack(f">{cnt}{fmt_char}", data[8:8+cnt*entry_sz]))
            snapshots.append({'box': b, 'orig_name': b['name'], 'orig_offsets': offsets})
    walk(moov_boxes, _visit)
    return snapshots


def apply_shift(snapshots, shift):
    for snap in snapshots:
        b = snap['box']
        offsets = [o + shift for o in snap['orig_offsets']]
        is_co64 = (snap['orig_name'] == b'co64') or (max(offsets, default=0) > 0xFFFFFFFF)
        fmt_char = "Q" if is_co64 else "I"
        b['name'] = b'co64' if is_co64 else b'stco'
        b['data'] = struct.pack(">II", 0, len(offsets)) + struct.pack(f">{len(offsets)}{fmt_char}", *offsets)


# --------------------------------------------------------------------------
# Bit-level operations
# --------------------------------------------------------------------------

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

    def se(self):
        v = self.ue()
        sign = 1 if (v & 1) else -1
        return sign * ((v + 1) // 2)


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
        for bit in bitlist[i:i+8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def exp_golomb_code(codeNum):
    if codeNum == 0:
        return [1]
    if codeNum < 0:
        raise PoisonError(f"Cannot encode negative Exp-Golomb value ({codeNum}).")
    k = 0
    while (1 << (k + 1)) - 1 <= codeNum:
        k += 1
    suffix = codeNum - ((1 << k) - 1)
    return [0] * k + [1] + int_to_bits(suffix, k)


def rbsp_unescape(nal):
    out = bytearray(); zero_run = 0; i = 0; n = len(nal)
    while i < n:
        b = nal[i]
        if zero_run >= 2 and b == 0x03 and i + 1 < n and nal[i+1] <= 0x03:
            zero_run = 0; i += 1; continue
        out.append(b)
        zero_run = zero_run + 1 if b == 0 else 0
        i += 1
    return bytes(out)


def rbsp_escape(nal):
    out = bytearray(); zero_run = 0
    for b in nal:
        if zero_run >= 2 and b <= 0x03:
            out.append(0x03); zero_run = 0
        out.append(b)
        zero_run = zero_run + 1 if b == 0 else 0
    return bytes(out)


# --------------------------------------------------------------------------
# SPS Parsing: HEVC (H.265) & AVC (H.264)
# --------------------------------------------------------------------------

def skip_hevc_ptl(br, max_sub_layers_minus1):
    br.u(2 + 1 + 5 + 32 + 4 + 44 + 8)
    sub_profile_present = []
    sub_level_present = []
    for _ in range(max_sub_layers_minus1):
        sub_profile_present.append(br.u(1))
        sub_level_present.append(br.u(1))
    if max_sub_layers_minus1 > 0:
        for _ in range(max_sub_layers_minus1, 8): br.u(2)
    for i in range(max_sub_layers_minus1):
        if sub_profile_present[i]: br.u(88)
        if sub_level_present[i]: br.u(8)


def parse_hevc_sps(rbsp):
    br = BitReader(rbsp)
    br.pos = 16
    br.u(4)
    max_sub_layers_minus1 = br.u(3)
    br.u(1)
    skip_hevc_ptl(br, max_sub_layers_minus1)
    br.ue()
    chroma_format_idc = br.ue()
    separate_colour_plane_flag = br.u(1) if chroma_format_idc == 3 else 0
    pic_width = br.ue()
    pic_height = br.ue()

    block_start = br.pos
    conf_flag = br.u(1)
    left = right = top = bottom = 0
    if conf_flag:
        left = br.ue(); right = br.ue(); top = br.ue(); bottom = br.ue()
    block_end = br.pos

    chroma_array_type = 0 if separate_colour_plane_flag else chroma_format_idc
    if chroma_array_type == 0:
        crop_x, crop_y = 1, 1
    else:
        crop_x = 2 if chroma_format_idc in (1, 2) else 1
        crop_y = 2 if chroma_format_idc == 1 else 1

    return {
        "codec": "hevc", "chroma_format_idc": chroma_format_idc,
        "pic_width": pic_width, "pic_height": pic_height,
        "crop_x": crop_x, "crop_y": crop_y,
        "left": left, "right": right, "top": top, "bottom": bottom,
        "block_start": block_start, "block_old_len": block_end - block_start,
    }


def parse_avc_sps(rbsp):
    br = BitReader(rbsp)
    br.pos = 8
    profile_idc = br.u(8)
    br.u(8 + 8)
    br.ue()

    chroma_format_idc = 1
    separate_colour_plane_flag = 0
    if profile_idc in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135):
        chroma_format_idc = br.ue()
        if chroma_format_idc == 3: separate_colour_plane_flag = br.u(1)
        br.ue()
        br.ue()
        br.u(1)
        if br.u(1):
            for i in range(12 if chroma_format_idc == 3 else 8):
                if br.u(1):
                    size = 16 if i < 6 else 64
                    last_scale, next_scale = 8, 8
                    for _ in range(size):
                        if next_scale != 0:
                            next_scale = (last_scale + br.se() + 256) % 256
                        last_scale = last_scale if next_scale == 0 else next_scale

    br.ue()
    pic_order_cnt_type = br.ue()
    if pic_order_cnt_type == 0:
        br.ue()
    elif pic_order_cnt_type == 1:
        br.u(1)
        br.se()
        br.se()
        for _ in range(br.ue()): br.se()

    br.ue()
    br.u(1)
    pic_width_in_mbs_minus1 = br.ue()
    pic_height_in_map_units_minus1 = br.ue()
    frame_mbs_only_flag = br.u(1)
    if not frame_mbs_only_flag: br.u(1)
    br.u(1)

    block_start = br.pos
    frame_cropping_flag = br.u(1)
    left = right = top = bottom = 0
    if frame_cropping_flag:
        left = br.ue(); right = br.ue(); top = br.ue(); bottom = br.ue()
    block_end = br.pos

    pic_width = (pic_width_in_mbs_minus1 + 1) * 16
    pic_height = (2 - frame_mbs_only_flag) * (pic_height_in_map_units_minus1 + 1) * 16

    chroma_array_type = 0 if separate_colour_plane_flag else chroma_format_idc
    if chroma_array_type == 0:
        crop_x, crop_y = 1, 2 - frame_mbs_only_flag
    else:
        sub_w = 2 if chroma_format_idc in (1, 2) else 1
        sub_h = 2 if chroma_format_idc == 1 else 1
        crop_x = sub_w
        crop_y = sub_h * (2 - frame_mbs_only_flag)

    return {
        "codec": "avc", "chroma_format_idc": chroma_format_idc,
        "pic_width": pic_width, "pic_height": pic_height,
        "crop_x": crop_x, "crop_y": crop_y,
        "left": left, "right": right, "top": top, "bottom": bottom,
        "block_start": block_start, "block_old_len": block_end - block_start,
    }


def compute_target_offsets(info, args):
    crop_x, crop_y = info["crop_x"], info["crop_y"]
    pic_w, pic_h = info["pic_width"], info["pic_height"]

    left = args.crop_left if args.crop_left is not None else info["left"]
    right = args.crop_right if args.crop_right is not None else info["right"]
    top = args.crop_top if args.crop_top is not None else info["top"]
    bottom = args.crop_bottom if args.crop_bottom is not None else info["bottom"]

    explicit_mode = any(x is not None for x in [
        args.width, args.height,
        args.crop_left, args.crop_right, args.crop_top, args.crop_bottom,
        args.orig_width, args.orig_height
    ])

    # 1. АВТО-РАСЧЕТ ДЛЯ ПОЛЕЙ ORIGINAL (MediaInfo Spoofing)
    if args.orig_width is not None:
        target = args.orig_width
        # Вычисляем нужный кроп в пикселях через модуль 2^32
        crop_px = (pic_w - target) % (1 << 32)
        left = crop_px // crop_x
        right = 0
        actual_orig = (pic_w - left * crop_x) % (1 << 32)
        if actual_orig != target:
            log("WARN", f"Запрошен --orig-width {target}, но из-за кратности ({crop_x}px) получилось {actual_orig}")

    if args.orig_height is not None:
        target = args.orig_height
        crop_px = (pic_h - target) % (1 << 32)
        top = crop_px // crop_y
        bottom = 0
        actual_orig = (pic_h - top * crop_y) % (1 << 32)
        if actual_orig != target:
            log("WARN", f"Запрошен --orig-height {target}, но из-за кратности ({crop_y}px) получилось {actual_orig}")

    # 2. Стандартный ресайз видимой области (Width / Height)
    if args.width is not None and args.orig_width is None:
        target_w = args.width
        raw_crop_w_px = pic_w - target_w
        right = max(0, (raw_crop_w_px // crop_x) - left)

    if args.height is not None and args.orig_height is None:
        target_h = args.height
        raw_crop_h_px = pic_h - target_h
        bottom = max(0, (raw_crop_h_px // crop_y) - top)

    # 3. Режим фаззера по умолчанию
    if not explicit_mode:
        if args.axis in ("width", "both"):
            needed_sum = -(-(pic_w + args.crop_excess) // crop_x)
            right = max(right + 1, needed_sum - left)

        if args.axis in ("height", "both"):
            needed_sum = -(-(pic_h + args.crop_excess) // crop_y)
            bottom = max(bottom + 1, needed_sum - top)

    return left, right, top, bottom


def build_poisoned_sps(rbsp, info, new_left, new_right, new_top, new_bottom):
    bits = bytes_to_bits(rbsp)
    new_block = ([1] + exp_golomb_code(new_left) + exp_golomb_code(new_right) +
                 exp_golomb_code(new_top) + exp_golomb_code(new_bottom))

    last_one = max((i for i, b in enumerate(bits) if b), default=-1)
    if last_one < info["block_start"] + info["block_old_len"] - 1:
        raise PoisonError("SPS rbsp_trailing_bits precede cropping block -- malformed SPS.")

    content = bits[:last_one]
    new_content = (content[:info["block_start"]] + new_block +
                   content[info["block_start"]+info["block_old_len"]:])
    pad = (-(len(new_content) + 1)) % 8
    final_bits = new_content + [1] + [0] * pad
    return bits_to_bytes(final_bits)


# --------------------------------------------------------------------------
# Codec Configuration Record Handlers (hvcC / avcC)
# --------------------------------------------------------------------------

def parse_hvcc_arrays(hvcc_data):
    if len(hvcc_data) < 23: raise PoisonError("hvcC box too short.")
    header = hvcc_data[:22]
    num_arrays = hvcc_data[22]
    p = 23; arrays = []
    for _ in range(num_arrays):
        if p + 3 > len(hvcc_data): raise PoisonError("hvcC array header overflow.")
        hdr = hvcc_data[p]
        nal_type = hdr & 0x3F
        array_completeness = (hdr >> 7) & 1
        num_nalus = struct.unpack(">H", hvcc_data[p+1:p+3])[0]
        p += 3; nalus = []
        for _ in range(num_nalus):
            if p + 2 > len(hvcc_data): raise PoisonError("hvcC NAL len overflow.")
            length = struct.unpack(">H", hvcc_data[p:p+2])[0]
            p += 2
            if p + length > len(hvcc_data): raise PoisonError("hvcC NAL data overflow.")
            nalus.append(hvcc_data[p:p+length])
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


def parse_avcc_record(avcc_data):
    if len(avcc_data) < 7: raise PoisonError("avcC box too short.")
    header = avcc_data[:5]
    num_sps = avcc_data[5] & 0x1F
    p = 6; sps_list = []
    for _ in range(num_sps):
        if p + 2 > len(avcc_data): raise PoisonError("avcC SPS len overflow.")
        sps_len = struct.unpack(">H", avcc_data[p:p+2])[0]
        p += 2
        if p + sps_len > len(avcc_data): raise PoisonError("avcC SPS data overflow.")
        sps_list.append(avcc_data[p:p+sps_len])
        p += sps_len
    if p >= len(avcc_data): raise PoisonError("avcC missing PPS section.")
    num_pps = avcc_data[p]
    p += 1; pps_list = []
    for _ in range(num_pps):
        if p + 2 > len(avcc_data): raise PoisonError("avcC PPS len overflow.")
        pps_len = struct.unpack(">H", avcc_data[p:p+2])[0]
        p += 2
        if p + pps_len > len(avcc_data): raise PoisonError("avcC PPS data overflow.")
        pps_list.append(avcc_data[p:p+pps_len])
        p += pps_len
    return header, sps_list, pps_list, avcc_data[p:]


def build_avcc(header, sps_list, pps_list, tail):
    out = bytearray(header)
    out.append(0xE0 | (len(sps_list) & 0x1F))
    for sps in sps_list: out += struct.pack(">H", len(sps)) + sps
    out.append(len(pps_list))
    for pps in pps_list: out += struct.pack(">H", len(pps)) + pps
    out += tail
    return bytes(out)


def parse_sample_entries(stsd_data):
    if len(stsd_data) < 8: raise PoisonError("Malformed 'stsd' box (too short).")
    entry_count = struct.unpack(">I", stsd_data[4:8])[0]
    entries = []; p = 8
    for _ in range(entry_count):
        if p + 8 > len(stsd_data): raise PoisonError("'stsd' declares more entries than present.")
        size, fourcc = struct.unpack(">I4s", stsd_data[p:p+8])
        if size < 8 or p + size > len(stsd_data): raise PoisonError(f"Malformed entry {fourcc!r}.")
        entries.append({"fourcc": fourcc, "raw": stsd_data[p:p+size]})
        p += size
    return entries


def mutate_video_sample_entry(entry_raw):
    if len(entry_raw) < 8 + 78: raise PoisonError("Sample entry too short.")
    size, fourcc = struct.unpack(">I4s", entry_raw[0:8])
    fixed = entry_raw[8:8+78]
    children = parse_boxes(entry_raw[8+78:size])

    # Most trusted place for the source's real width/height: VisualSampleEntry's OWN width/height
    # fields (ISO/IEC 14496-12 8.5.2 - offsets 24/26 within `fixed`, right after the two 2-byte
    # pre_defined/reserved pairs and the 12-byte pre_defined block), authored directly by whichever
    # encoder (evc0/evc1/evc2) produced this file. NOT re-derived from this same file's own SPS
    # pic_width/crop fields (that's exactly what's about to be mutated - trusting a value derived
    # from it would be circular), and no external re-probe (ffprobe/MediaInfo) needed either - every
    # other lib.evwrite patch is a pure, self-contained byte transform with no subprocess
    # dependency, and this field is already sitting right here in the same 78 "fixed" bytes every
    # other branch below already parses.
    source_width, source_height = struct.unpack(">HH", fixed[24:28])

    # Automated mode has exactly two branches, no manual crop/axis/fuzzer knobs at all - args is
    # built here instead of coming from argparse, but compute_target_offsets itself is untouched
    # (same code, same logic as the manual tool) so both branches go through the exact codepath a
    # real `python om_crop_hvcavc.py ... --width {w+2} --height {h+2} [...]` invocation would.
    if fourcc in HVCC_FOURCCS:
        # HEVC: python om_crop_hvcavc.py --width {source_width+2} --height {source_height+2}
        args = argparse.Namespace(
            width=source_width + 2, height=source_height + 2,
            orig_width=None, orig_height=None,
            crop_left=None, crop_right=None, crop_top=None, crop_bottom=None,
            axis="both", crop_excess=2,
        )
        hvcc_boxes = find_box(children, [b'hvcC'])
        if not hvcc_boxes or not hvcc_boxes[0]['data']: raise PoisonError("hvcC missing.")
        hvcc_box = hvcc_boxes[0]
        header, arrays = parse_hvcc_arrays(hvcc_box['data'])
        sps_arrays = [a for a in arrays if a["nal_type"] == 33 and a["nalus"]]
        if not sps_arrays: raise PoisonError("hvcC has no SPS.")
        rbsp = rbsp_unescape(sps_arrays[0]["nalus"][0])
        info = parse_hevc_sps(rbsp)
        new_l, new_r, new_t, new_b = compute_target_offsets(info, args)
        sps_arrays[0]["nalus"][0] = rbsp_escape(build_poisoned_sps(rbsp, info, new_l, new_r, new_t, new_b))
        hvcc_box['data'] = build_hvcc(header, arrays)

    elif fourcc in AVCC_FOURCCS:
        # H.264: python om_crop_hvcavc.py --width {source_width+2} --height {source_height+2}
        #        --orig-width {source_width} --orig-height {source_height}
        # Same command shape as the HEVC branch plus --orig-width/--orig-height - per
        # compute_target_offsets' own precedence, that makes it take branch 1 (auto-calc for the
        # ORIGINAL fields) instead of branch 2 (--width/--height) on both axes, exactly as it would
        # if that literal command were run by hand - this mirrors that outcome, not a "fixed" one.
        args = argparse.Namespace(
            width=source_width + 2, height=source_height + 2,
            orig_width=source_width, orig_height=source_height,
            crop_left=None, crop_right=None, crop_top=None, crop_bottom=None,
            axis="both", crop_excess=2,
        )
        avcc_boxes = find_box(children, [b'avcC'])
        if not avcc_boxes or not avcc_boxes[0]['data']: raise PoisonError("avcC missing.")
        avcc_box = avcc_boxes[0]
        header, sps_list, pps_list, tail = parse_avcc_record(avcc_box['data'])
        if not sps_list: raise PoisonError("avcC has no SPS.")
        rbsp = rbsp_unescape(sps_list[0])
        info = parse_avc_sps(rbsp)
        new_l, new_r, new_t, new_b = compute_target_offsets(info, args)
        sps_list[0] = rbsp_escape(build_poisoned_sps(rbsp, info, new_l, new_r, new_t, new_b))
        avcc_box['data'] = build_avcc(header, sps_list, pps_list, tail)
    else:
        raise PoisonError(f"Unsupported fourcc: {fourcc.decode('latin1', 'replace')}")

    new_entry_body = fixed + build_boxes(children)
    report = {
        "codec": info["codec"], "pic_width": info["pic_width"], "pic_height": info["pic_height"],
        "source_width": source_width, "source_height": source_height,
        "crop_orig": (info["left"], info["right"], info["top"], info["bottom"]),
        "crop_new": (new_l, new_r, new_t, new_b),
    }
    return struct.pack(">I4s", len(new_entry_body) + 8, fourcc) + new_entry_body, report


# --------------------------------------------------------------------------
# Main Orchestration
# --------------------------------------------------------------------------

def process_file(input_file, output_file):
    if not os.path.exists(input_file): raise PoisonError(f"File '{input_file}' does not exist.")
    file_size = os.path.getsize(input_file)
    if file_size < 16: raise PoisonError("File is too small to be a valid MP4.")

    top_boxes = get_top_boxes(input_file)
    moov_candidates = [b for b in top_boxes if b['name'] == b'moov']
    mdat_candidates = [b for b in top_boxes if b['name'] == b'mdat']
    if not moov_candidates or not mdat_candidates:
        raise PoisonError("Mandatory atoms ('moov' / 'mdat') missing.")

    moov_entry = moov_candidates[0]
    moov_off, moov_size = moov_entry['offset'], moov_entry['size']
    mdat_off = mdat_candidates[0]['offset']

    with open(input_file, "rb") as f:
        f.seek(moov_off)
        m_size, _ = struct.unpack(">I4s", f.read(8))
        moov_header_len = 16 if m_size == 1 else 8
        f.seek(moov_off + moov_header_len)
        moov_payload = f.read(moov_size - moov_header_len)

    moov_boxes = parse_boxes(moov_payload)
    if not moov_boxes: raise PoisonError("'moov' box is empty or failed to parse.")

    video_trak = None
    for trak in find_box(moov_boxes, [b'trak']):
        hdlr = find_box(trak['children'], [b'mdia', b'hdlr'])
        if hdlr and len(hdlr[0]['data']) >= 12 and hdlr[0]['data'][8:12] == b'vide':
            video_trak = trak
            break
    if not video_trak: raise PoisonError("No video track ('vide' handler) found in moov.")

    stbl = require_box(video_trak['children'], [b'mdia', b'minf', b'stbl'])
    stsd = require_box(stbl['children'], [b'stsd'])
    entries = parse_sample_entries(stsd['data'])
    idx = next((i for i, e in enumerate(entries) if e['fourcc'] in ALL_SUPPORTED_FOURCCS), None)
    if idx is None:
        raise PoisonError("No AVC/HEVC sample entry in 'stsd' (not supported track).")

    entries[idx]['raw'], report = mutate_video_sample_entry(entries[idx]['raw'])

    out_stsd = bytearray(struct.pack(">II", 0, len(entries)))
    for e in entries: out_stsd += e["raw"]
    stsd['data'] = bytes(out_stsd)

    snapshots = snapshot_chunk_offset_boxes(moov_boxes)

    # Pass 1
    apply_shift(snapshots, 0)
    new_moov_size = len(build_boxes(moov_boxes)) + moov_header_len
    delta = new_moov_size - moov_size

    # Pass 2
    shift = delta if moov_off < mdat_off else 0
    apply_shift(snapshots, shift)
    new_moov_body = build_boxes(moov_boxes)
    new_moov_size = len(new_moov_body) + moov_header_len
    if new_moov_size - moov_size != delta:
        raise PoisonError("moov size changed across passes (offset boundary crossing).")

    # STREAM WRITING
    top_boxes.sort(key=lambda x: x['offset'])
    with open(input_file, "rb") as f_in, open(output_file, "wb") as f_out:
        for box in top_boxes:
            f_in.seek(box['offset'])
            if box['name'] == b'moov':
                if moov_header_len == 16:
                    f_out.write(struct.pack(">I4sQ", 1, b'moov', new_moov_size))
                else:
                    f_out.write(struct.pack(">I4s", new_moov_size, b'moov'))
                f_out.write(new_moov_body)
            else:
                bytes_to_copy = box['size']
                while bytes_to_copy > 0:
                    chunk = f_in.read(min(bytes_to_copy, 16 * 1024 * 1024))
                    if not chunk: break
                    f_out.write(chunk)
                    bytes_to_copy -= len(chunk)

    log("SUCCESS", f"Saved '{output_file}': {report['codec'].upper()} pic_size={report['pic_width']}x{report['pic_height']} "
                   f"source={report['source_width']}x{report['source_height']} crop {report['crop_orig']} -> {report['crop_new']}, delta={delta:+d}B")


def main():
    parser = argparse.ArgumentParser(description="MP4 SPS crop editor (H.264 / H.265) - automated, no manual crop knobs.")
    parser.add_argument("input", help="Path to input MP4 file")
    parser.add_argument("output", help="Path to output MP4 file")
    args = parser.parse_args()

    try:
        process_file(args.input, args.output)
    except PermissionError as e:
        log("ERROR", f"Permission denied (файл открыт в плеере?): {e}")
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
