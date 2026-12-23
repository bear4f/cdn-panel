"""Two-step login: time-based codes (RFC 6238) and the QR code that authenticator apps scan."""
import base64
import hashlib
import hmac
import secrets
import struct
import time


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code(secret, step):
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def verify(secret, given, last=0, now=None):
    """-> the 30-second step the code belongs to, or None. Steps up to `last` were used already and do not count again."""
    step = int((time.time() if now is None else now) // 30)
    for s in (step, step - 1, step + 1):
        if s > last and hmac.compare_digest(code(secret, s), given):
            return s
    return None


def uri(secret, host):
    return f"otpauth://totp/CDN:{host[:36]}?secret={secret}&issuer=CDN"


# ---------- QR code: versions 1 to 5, error correction L, bytes. One block each, which keeps this short ----------
SIZES = ((19, 7), (34, 10), (55, 15), (80, 20), (108, 26))
MASKS = (lambda r, c: (r + c) % 2, lambda r, c: r % 2, lambda r, c: c % 3, lambda r, c: (r + c) % 3, lambda r, c: (r // 2 + c // 3) % 2,
         lambda r, c: r * c % 2 + r * c % 3, lambda r, c: (r * c % 2 + r * c % 3) % 2, lambda r, c: ((r + c) % 2 + r * c % 3) % 2)
EXP = [1]
for _ in range(254):
    EXP.append(EXP[-1] << 1 ^ (0x11D if EXP[-1] & 128 else 0))
LOG = {v: i for i, v in enumerate(EXP)}


def _times(a, b):
    return EXP[(LOG[a] + LOG[b]) % 255] if a and b else 0


def _check_bytes(data, n):
    poly = [1]
    for i in range(n):
        poly = [a ^ _times(b, EXP[i]) for a, b in zip(poly + [0], [0] + poly)]
    rest = list(data) + [0] * n
    for i in range(len(data)):
        lead = rest[i]
        for k, p in enumerate(poly):
            rest[i + k] ^= _times(p, lead)
    return rest[-n:]


def _penalty(m):
    n, total = len(m), 0
    for lines in (m, list(zip(*m))):
        for line in lines:
            run = 1
            for i in range(1, n + 1):
                if i < n and line[i] == line[i - 1]:
                    run += 1
                else:
                    total += run - 2 if run >= 5 else 0
                    run = 1
            text = "".join(map(str, line))
            total += 40 * sum(text.startswith(p, i) for p in ("10111010000", "00001011101") for i in range(n - 10))
    total += 3 * sum(m[r][c] == m[r + 1][c] == m[r][c + 1] == m[r + 1][c + 1] for r in range(n - 1) for c in range(n - 1))
    return total + 10 * int(abs(sum(map(sum, m)) * 100 / n / n - 50) // 5)


def qr(text):
    """-> rows of '0' and '1', without the white border."""
    raw = text.encode()
    version = next((v for v, (size, _) in enumerate(SIZES, 1) if len(raw) + 2 <= size), None)
    if not version:
        raise ValueError("内容太长")
    size, extra = SIZES[version - 1]
    bits = "0100" + f"{len(raw):08b}" + "".join(f"{b:08b}" for b in raw) + "0000"
    data = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    data += [(0xEC, 0x11)[i % 2] for i in range(size - len(data))]
    stream = "".join(f"{b:08b}" for b in data + _check_bytes(data, extra)) + "0" * 7
    n = 17 + 4 * version
    grid = [[None] * n for _ in range(n)]
    for top, left in ((0, 0), (0, n - 7), (n - 7, 0)):
        for r in range(-1, 8):
            for c in range(-1, 8):
                if 0 <= top + r < n and 0 <= left + c < n:
                    ring = max(abs(r - 3), abs(c - 3))
                    grid[top + r][left + c] = int(ring != 2 and ring != 4)
    if version > 1:
        for r in range(-2, 3):
            for c in range(-2, 3):
                grid[n - 7 + r][n - 7 + c] = int(max(abs(r), abs(c)) != 1)
    for i in range(8, n - 8):
        grid[6][i] = grid[i][6] = (i + 1) % 2
    spots = [[(8, i) for i in (0, 1, 2, 3, 4, 5, 7)] + [(8, 8), (7, 8)] + [(i, 8) for i in range(5, -1, -1)],
             [(n - 1 - i, 8) for i in range(7)] + [(8, n - 8 + i) for i in range(8)]]
    for r, c in spots[0] + spots[1] + [(n - 8, 8)]:
        grid[r][c] = 1
    free, up = [], True
    for right in (c if c > 6 else c - 1 for c in range(n - 1, 0, -2)):
        for r in (range(n - 1, -1, -1) if up else range(n)):
            free += [(r, c) for c in (right, right - 1) if grid[r][c] is None]
        up = not up
    best = None
    for k, mask in enumerate(MASKS):
        m = [list(row) for row in grid]
        for (r, c), b in zip(free, stream):
            m[r][c] = int(b) ^ (mask(r, c) == 0)
        fmt = (1 << 3 | k) << 10
        rest = fmt
        for i in range(14, 9, -1):
            if rest >> i & 1:
                rest ^= 0x537 << (i - 10)
        fmt = f"{(fmt | rest) ^ 0x5412:015b}"
        for where in spots:
            for (r, c), b in zip(where, fmt):
                m[r][c] = int(b)
        score = _penalty(m)
        if best is None or score < best[0]:
            best = score, m
    return ["".join(map(str, row)) for row in best[1]]
