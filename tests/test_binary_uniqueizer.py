#!/usr/bin/env python3
"""Unit checks for the p.2 documentary/binary uniqueizer helpers."""
from pathlib import Path
import tempfile
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kraken import media, uniqueizer


def main():
    args = media.documentary_meta_args(model="iPhone 14 Pro", software="17.5.1", salt=7)
    assert "-map_metadata" in args and "-1" in args
    assert "+faststart+use_metadata_tags" in args
    assert "com.apple.quicktime.make=Apple" in args
    assert "com.apple.quicktime.model=iPhone 14 Pro" in args
    assert "com.apple.quicktime.software=17.5.1" in args
    assert any(a.startswith("com.apple.quicktime.creationdate=") for a in args)

    filt = media.scale_filter(percent=0.015)
    assert "iw*0.9850" in filt and "ih*0.9850" in filt
    assert "scale=trunc(iw*" in filt
    assert "-g" in media.binary_jitter_args(crf=20)
    assert media.audio_jitter_args()

    payload = b"X" * 32
    atom = media.random_atom_bytes(32, 32)
    assert len(atom) == 32
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "sample.mp4"
        f.write_bytes(b"ftyp" + b"Lavf63.1.102 x264 encoder HandBrake")
        before = f.stat().st_size
        found = media.scrub_generator_traces(f)
        assert found
        assert f.stat().st_size == before
        assert not media.has_generator_traces(f), media.has_generator_traces(f)
        assert media.push_free_atom(f, payload)
        b = f.read_bytes()
        assert b[-(len(payload)+8):-len(payload)] == (len(payload)+8).to_bytes(4, "big") + b"free"
        assert b[-len(payload):] == payload

    names = {uniqueizer.native_ios_name("ios", ".mp4") for _ in range(1000)}
    assert len(names) > 850, f"name generator unexpectedly repetitive: {len(names)}"
    assert all(n.startswith("IMG_") and n.endswith(".mp4") and len(n)==12 for n in names)
    print("test_binary_uniqueizer: OK")


if __name__ == "__main__":
    main()
