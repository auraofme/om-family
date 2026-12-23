import os
import shutil
import struct
import sys
import traceback

if sys.stdout and hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

# ============================================================================
# CONFIG - tune these instead of editing the logic below
# ============================================================================

INPUT_FILE = None   # if None, must be given as the sole CLI argument
OUTPUT_FILE = None  # if None, defaults to INPUT_FILE with "_poisoned" before the extension

# What to write into the video VisualSampleEntry's OWN declared width/height
# fields (ISO/IEC 14496-12 8.5.2 - the two u16 fields inside the sample
# entry's fixed 78-byte block, at relative offsets 24/26). This is a THIRD,
# independent place dimensions live in an MP4 - separate from both the SPS's
# pic_width/pic_height (what om_hvc_v3's conformance-window poison touches)
# and tkhd's own width/height (never touched by anything here). mediainfo
# does not cross-check this field against either of the other two, so
# zeroing it leaves every commonly-inspected number (tkhd, SPS, mediainfo's
# own Width/Height summary) completely untouched while the sample entry's
# own declared render surface is nonsensical.
TARGET_WIDTH = 0
TARGET_HEIGHT = 0

HVCC_FOURCCS = (b'hvc1', b'hev1')


class PoisonError(Exception):
    """Expected/recognized failure -- unsupported or malformed source."""


def log(level, msg):
    prefixes = {"INFO": "[*]", "SUCCESS": "[+]", "ERROR": "[-]", "WARN": "[!]"}
    print(f"{prefixes.get(level, '[*]')} {msg}")


# ============================================================================
# Nothing in this file ever changes any box's SIZE - only two existing u16
# fields at a fixed, already-computed absolute file offset get overwritten.
# That means none of the stale-offset/two-pass-size machinery the rest of
# this file's history needed even applies here: moov never moves, mdat
# never moves, stco/stsz/stsc/stts/stss are never touched (they don't need
# to be - nothing shifted). The whole file is copied byte-for-byte and then
# exactly 4 bytes are overwritten in place at a known offset.
# ============================================================================

def get_top_boxes(file_path):
    top_boxes = []
    file_size = os.path.getsize(file_path)
    with open(file_path, "rb") as f:
        while f.tell() < file_size:
            offset = f.tell()
            header = f.read(8)
            if len(header) < 8:
                break
            size, name = struct.unpack(">I4s", header)
            if size == 1:
                if offset + 16 > file_size:
                    raise PoisonError("Truncated 64-bit box header.")
                size = struct.unpack(">Q", f.read(8))[0]
            elif size == 0:
                size = file_size - offset
            if size < 8 or offset + size > file_size:
                raise PoisonError(f"Malformed box '{name.decode('latin1', 'replace')}' at offset {offset}.")
            top_boxes.append({'name': name, 'offset': offset, 'size': size})
            f.seek(offset + size)
    return top_boxes


def iter_boxes(data, start, end):
    pos = start
    while pos + 8 <= end:
        size, name = struct.unpack(">I4s", data[pos:pos + 8])
        header_len = 8
        if size == 1:
            if pos + 16 > end:
                raise PoisonError("Truncated 64-bit box header.")
            size = struct.unpack(">Q", data[pos + 8:pos + 16])[0]
            header_len = 16
        elif size == 0:
            size = end - pos
        if size < header_len or pos + size > end:
            raise PoisonError(f"Malformed box '{name.decode('latin1', 'replace')}' at offset {pos}.")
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


def find_video_trak(data, moov_start, moov_end):
    for name, box_start, payload_start, payload_end in iter_boxes(data, moov_start, moov_end):
        if name != b'trak':
            continue
        try:
            _, mdia_p, mdia_e = find_path(data, payload_start, payload_end, [b'mdia'])
            _, hdlr_p, hdlr_e = find_path(data, mdia_p, mdia_e, [b'hdlr'])
        except PoisonError:
            continue
        if data[hdlr_p + 8:hdlr_p + 12] == b'vide':
            return box_start, payload_start, payload_end
    raise PoisonError("No video track ('vide' handler) found in moov.")


def process_file(input_file, output_file):
    if not os.path.exists(input_file):
        raise PoisonError(f"File '{input_file}' does not exist.")
    if os.path.getsize(input_file) < 16:
        raise PoisonError("File is too small to be a valid MP4.")
    if os.path.abspath(input_file) == os.path.abspath(output_file):
        raise PoisonError("Input and output paths must differ.")

    top_boxes = get_top_boxes(input_file)
    moov_entry = next((b for b in top_boxes if b['name'] == b'moov'), None)
    if moov_entry is None:
        raise PoisonError("'moov' box missing.")

    with open(input_file, "rb") as f:
        f.seek(moov_entry['offset'])
        m_size, _ = struct.unpack(">I4s", f.read(8))
        moov_header_len = 16 if m_size == 1 else 8
        moov_payload_abs = moov_entry['offset'] + moov_header_len
        f.seek(moov_payload_abs)
        moov_payload = f.read(moov_entry['size'] - moov_header_len)

    _, trak_p, trak_e = find_video_trak(moov_payload, 0, len(moov_payload))
    _, stbl_p, stbl_e = find_path(moov_payload, trak_p, trak_e, [b'mdia', b'minf', b'stbl'])
    _, stsd_p, stsd_e = find_path(moov_payload, stbl_p, stbl_e, [b'stsd'])

    entry_count = struct.unpack(">I", moov_payload[stsd_p + 4:stsd_p + 8])[0]
    if entry_count < 1:
        raise PoisonError("'stsd' has no sample entries.")
    entry_rel = stsd_p + 8
    entry_size, entry_fourcc = struct.unpack(">I4s", moov_payload[entry_rel:entry_rel + 8])
    if entry_fourcc not in HVCC_FOURCCS:
        raise PoisonError(f"Video sample entry is {entry_fourcc!r}, not HEVC (hvc1/hev1).")
    if entry_size < 8 + 78:
        raise PoisonError("Sample entry too short.")

    dims_off_rel = entry_rel + 8 + 24  # 8 = entry's own box header, 24 = fixed-block offset to width
    old_w, old_h = struct.unpack(">HH", moov_payload[dims_off_rel:dims_off_rel + 4])
    dims_off_abs = moov_payload_abs + dims_off_rel

    shutil.copyfile(input_file, output_file)
    with open(output_file, "r+b") as f:
        f.seek(dims_off_abs)
        f.write(struct.pack(">HH", TARGET_WIDTH, TARGET_HEIGHT))

    log("SUCCESS", f"Saved '{output_file}': {entry_fourcc.decode()} VisualSampleEntry "
                    f"width/height {old_w}x{old_h} -> {TARGET_WIDTH}x{TARGET_HEIGHT} "
                    f"@ absolute offset {dims_off_abs} - nothing else in the file touched.")


def main():
    if INPUT_FILE is not None:
        input_file = INPUT_FILE
        output_file = OUTPUT_FILE
    else:
        if len(sys.argv) < 2:
            log("ERROR", "Usage: python om_hvc_v4.py <input.mp4> [output.mp4]  "
                          "(or set INPUT_FILE/OUTPUT_FILE in the CONFIG block at the top of this file)")
            sys.exit(1)
        input_file = sys.argv[1]
        output_file = sys.argv[2] if len(sys.argv) > 2 else None

    if output_file is None:
        root, ext = os.path.splitext(input_file)
        output_file = f"{root}_poisoned{ext or '.mp4'}"

    try:
        process_file(input_file, output_file)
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
