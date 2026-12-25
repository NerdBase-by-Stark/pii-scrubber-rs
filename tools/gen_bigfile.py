"""Write one large synthetic log for the memory checks of spec 8.4 (R13, R4).

    python3 -I tools/gen_bigfile.py OUT_FILE MEGABYTES [--open-begin]

Ordinary log lines with a made-up serial (SN-...), an address and a host name, from a
fixed seed. With --open-begin, a private-key BEGIN line that never closes is written
near the top (the marker is assembled at run time so this file holds none).
Every value is made up.
"""
import random
import sys


def main() -> None:
    out, mb = sys.argv[1], int(sys.argv[2])
    open_begin = "--open-begin" in sys.argv[3:]
    rng = random.Random(8404)
    target = mb * 1000 * 1000
    written = 0
    with open(out, "w", encoding="ascii", newline="\n") as f:
        if open_begin:
            marker = "-----" + "BEGIN RSA PRIVATE" + " KEY-----"
            head = f"note: a cut-off key follows\n{marker}\nMIIEsyntheticAAAA\n"
            f.write(head)
            written += len(head)
        lines = []
        for i in range(20000):
            lines.append(
                f"2026-12-21T10:{i % 60:02d}:{(i * 7) % 60:02d}Z node{i % 97} link up peer "
                f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)} "
                f"unit SN-{rng.randrange(10**6, 10**8)} host n{i % 500}.example.net ok\n"
            )
        block = "".join(lines)
        while written < target:
            f.write(block)
            written += len(block)


if __name__ == "__main__":
    main()
