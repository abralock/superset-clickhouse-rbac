"""Store DefectDojo's vcr cassettes with decompressed response bodies.

Runs INSIDE a DefectDojo image, before its unit tests (run_unittests.sh), for
every image alike:  python decode_vcr_cassettes.py /app/unittests/vcr

The JIRA cassettes shipped with DefectDojo 2.40.3 hold gzip-compressed bodies
with `Content-Encoding: gzip`. vcrpy's replay under urllib3 2 hands the stored
body to the client without decompressing it, so every JIRA test fails with a
JSONDecodeError on gzip bytes; urllib3 1.26 (upstream image) decompresses.
DefectDojo hit the same when it moved to urllib3 2 and re-recorded the
cassettes with plain bodies (PR #12355, release 2.46.0, no code change).

This applies vcrpy's own `decode_compressed_response` transform
(vcr.filters.decode_response: decompress the body, drop Content-Encoding,
fix Content-Length) to every recorded response, so the cassettes replay the
same JSON under urllib3 1.26 and 2. Real HTTP decompression is not affected.
"""
import pathlib
import sys

from vcr.filters import decode_response
from vcr.serializers import yamlserializer


def main(root):
    files = changed = 0
    for path in sorted(pathlib.Path(root).rglob("*.yaml")):
        cassette = yamlserializer.deserialize(path.read_text(encoding="utf-8"))
        interactions = cassette.get("interactions") or []
        n = 0
        for interaction in interactions:
            decoded = decode_response(interaction["response"])
            if decoded != interaction["response"]:
                interaction["response"] = decoded
                n += 1
        if n:
            path.write_text(yamlserializer.serialize(cassette), encoding="utf-8")
            files += 1
            changed += n
    print(f"decode_vcr_cassettes: {changed} responses decompressed in {files} cassettes under {root}")


if __name__ == "__main__":
    main(sys.argv[1])
