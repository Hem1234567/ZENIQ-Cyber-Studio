import struct, zlib, os, math

def png(size):
    rows = []
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            # dark background with emerald border ring and a simple shield/check shape
            nx, ny = x / size, y / size
            r, g, b, a = 5, 7, 9, 255
            # rounded square emerald frame
            edge = min(nx, ny, 1 - nx, 1 - ny)
            if edge < 0.055:
                r, g, b = 16, 185, 129
            # shield silhouette
            cx = abs(nx - 0.5)
            top = 0.24 <= ny <= 0.40 and cx < 0.24 - (0.40 - ny) * 0.3
            mid = 0.40 < ny <= 0.62 and cx < 0.24 * (1 - (ny - 0.40) / 0.34)
            if (0.24 <= ny <= 0.62 and (cx < 0.22 if ny < 0.42 else cx < max(0.0, 0.22 * (0.62 - ny) / 0.20))) or top or mid:
                r, g, b = 16, 185, 129
            # check mark in black
            if 0.44 <= ny <= 0.52 and abs((nx - 0.36) - (ny - 0.44)) < 0.045:
                r, g, b = 0, 0, 0
            if 0.46 <= ny <= 0.63 and abs((0.50 + (ny - 0.46) * 0.9) - nx) < 0.055:
                r, g, b = 0, 0, 0
            row += bytes([r, g, b, a])
        rows.append(bytes(row))
    raw = b''.join(rows)
    def chunk(tag, data):
        c = struct.pack('>I', len(data)) + tag + data
        return c + struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff)
    ihdr = struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b'')

def ico(pngbytes, size=256):
    header = struct.pack('<HHH', 0, 1, 1)
    # width/height byte 0 means 256
    entry = struct.pack('<BBBBHHII', 0, 0, 0, 0, 1, 32, len(pngbytes), 6 + 16)
    return header + entry + pngbytes

os.makedirs('src-tauri/icons', exist_ok=True)
os.makedirs('public', exist_ok=True)
p256 = png(256)
open('src-tauri/icons/icon.png', 'wb').write(p256)
open('src-tauri/icons/128x128@2x.png', 'wb').write(p256)
open('src-tauri/icons/128x128.png', 'wb').write(png(128))
open('src-tauri/icons/32x32.png', 'wb').write(png(32))
open('src-tauri/icons/icon.ico', 'wb').write(ico(p256))
open('public/icon.png', 'wb').write(p256)
print('icons written')
