"""Small read-only ZIP reader that retrieves only requested HTTP byte ranges."""
import io
import time
import urllib.request


class RangeZip(io.RawIOBase):
    def __init__(self, url, size):
        self.url = url
        self.size = int(size)
        self.position = 0
        self.downloaded = 0
        self.cache_start = -1
        self.cache = b""
        self.tail_start = max(0, self.size - 1024 * 1024)
        self.tail = self.fetch(self.tail_start, self.size - self.tail_start)

    def fetch(self, start, count):
        for attempt in range(4):
            request = urllib.request.Request(
                self.url + f"?download=1&start={start}&count={count}&attempt={attempt}",
                headers={
                    "Range": f"bytes={start}-{start + count - 1}",
                    "Accept-Encoding": "identity",
                    "User-Agent": "SecurityLogAnalyzer academic model comparison",
                },
            )
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    if response.status != 206:
                        raise ValueError("The dataset server did not honour the byte-range request.")
                    data = response.read(count + 1)
                if len(data) != count:
                    raise ValueError("The dataset server returned an unexpected byte-range length.")
                self.downloaded += count
                return data
            except Exception:
                if attempt == 3:
                    raise
                time.sleep(1 + attempt)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        self.position = offset if whence == 0 else self.position + offset if whence == 1 else self.size + offset
        return self.position

    def read(self, count=-1):
        count = self.size - self.position if count < 0 else min(count, self.size - self.position)
        if count <= 0:
            return b""
        if count > 64 * 1024 * 1024:
            raise ValueError("Unexpectedly large ZIP range requested.")
        if self.position >= self.tail_start:
            offset = self.position - self.tail_start
            data = self.tail[offset:offset + count]
        elif self.cache_start <= self.position and self.position + count <= self.cache_start + len(self.cache):
            offset = self.position - self.cache_start
            data = self.cache[offset:offset + count]
        else:
            self.cache_start = self.position
            self.cache = self.fetch(self.position, min(self.size - self.position, max(count, 65536)))
            data = self.cache[:count]
        self.position += len(data)
        return data
