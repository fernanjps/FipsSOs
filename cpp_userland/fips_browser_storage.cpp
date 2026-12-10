#include "fips_browser_net.hpp"

extern "C" {
#include "fips_str.h"
#include "fips_sys.h"
}

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fipsos::browser {
namespace {

constexpr const char* kExt2BookmarksPath = "/mnt/ext2/home/user/bookmarks.cfg";
constexpr const char* kBookmarksPath = "/mnt/fat0/bookmarks.cfg";
constexpr size_t kBookmarksBytes = kMaxBookmarks * (sizeof(BookmarkEntry) + 1U);

const char* active_bookmarks_path(bool for_write) noexcept {
    struct stat st{};
    if (!for_write && stat(kExt2BookmarksPath, &st) == 0) return kExt2BookmarksPath;
    if (for_write && stat("/mnt/ext2/home/user", &st) == 0 && S_ISDIR(st.st_mode)) return kExt2BookmarksPath;
    return kBookmarksPath;
}

bool write_download_file(const char* dir, const char* name, const uint8_t* data, size_t len,
                         char* path, size_t cap) noexcept {
    for (unsigned attempt = 0; attempt < 100U; ++attempt) {
        int n = attempt == 0 ? snprintf(path, cap, "%s/%s", dir, name) :
                              snprintf(path, cap, "%s/%u-%s", dir, attempt, name);
        if (n < 0 || static_cast<size_t>(n) >= cap) return false;
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd < 0) {
            if (errno == EEXIST) continue;
            return false;
        }
        size_t off = 0;
        while (off < len) {
            ssize_t written = write(fd, data + off, len - off);
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) break;
            off += static_cast<size_t>(written);
        }
        int rc = close(fd);
        if (off == len && rc == 0) return true;
        unlink(path);
        return false;
    }
    return false;
}

} // namespace

void browser_escape_html(const char* src, char* out, size_t cap) noexcept {
    size_t pos = 0;
    for (; *src && pos + 1 < cap; ++src) {
        const char* entity = nullptr;
        switch (*src) {
        case '&': entity = "&amp;"; break;
        case '<': entity = "&lt;"; break;
        case '>': entity = "&gt;"; break;
        case '"': entity = "&quot;"; break;
        case '\'': entity = "&#39;"; break;
        }
        if (!entity) {
            out[pos++] = *src;
            continue;
        }
        size_t n = strlen(entity);
        if (n >= cap - pos) break;
        memcpy(out + pos, entity, n);
        pos += n;
    }
    if (cap) out[pos] = '\0';
}

void browser_load_bookmarks(BrowserState* st) noexcept {
    st->bookmark_count = 0;
    uint8_t buf[kBookmarksBytes];
    size_t len = 0;
    if (fips_read_file(active_bookmarks_path(false), buf, sizeof(buf) - 1, &len) != 0) return;
    buf[len] = '\0';
    char* p = reinterpret_cast<char*>(buf);
    while (*p && st->bookmark_count < kMaxBookmarks) {
        char* eol = strchr(p, '\n');
        if (eol) {
            *eol = '\0';
            if (eol > p && eol[-1] == '\r') eol[-1] = '\0';
        }
        char* sep = strchr(p, '|');
        web_url_t parsed{};
        if (sep && strlen(sep + 1) < kUrlCap && web_url_parse(sep + 1, &parsed) == 0) {
            *sep = '\0';
            BookmarkEntry& b = st->bookmarks[st->bookmark_count++];
            fips_strlcpy(b.title, p[0] ? p : sep + 1, sizeof(b.title));
            fips_strlcpy(b.url, sep + 1, sizeof(b.url));
        }
        if (!eol) break;
        p = eol + 1;
    }
}

bool browser_add_bookmark(BrowserState* st, const char* title, const char* url) noexcept {
    if (!st || !url || strlen(url) >= kUrlCap || strpbrk(url, "\r\n")) return false;
    web_url_t parsed{};
    if (web_url_parse(url, &parsed) != 0) return false;
    for (int i = 0; i < st->bookmark_count; ++i) {
        if (strcmp(st->bookmarks[i].url, url) == 0) return true;
    }
    if (st->bookmark_count >= kMaxBookmarks) return false;
    BookmarkEntry& b = st->bookmarks[st->bookmark_count++];
    fips_strlcpy(b.title, (title && title[0]) ? title : url, sizeof(b.title));
    for (char* c = b.title; *c; ++c) {
        if (*c == '|' || *c == '\n' || *c == '\r') *c = ' ';
    }
    fips_strlcpy(b.url, url, sizeof(b.url));

    char out[kBookmarksBytes];
    size_t pos = 0;
    for (int i = 0; i < st->bookmark_count; ++i) {
        int n = snprintf(out + pos, sizeof(out) - pos, "%s|%s\n",
                         st->bookmarks[i].title, st->bookmarks[i].url);
        if (n < 0 || static_cast<size_t>(n) >= sizeof(out) - pos) return false;
        pos += static_cast<size_t>(n);
    }
    const char* dst_path = active_bookmarks_path(true);
    bool saved = fips_write_file(dst_path, reinterpret_cast<const uint8_t*>(out), pos) == 0;
    if (!saved && strcmp(dst_path, kBookmarksPath) != 0) {
        saved = fips_write_file(kBookmarksPath, reinterpret_cast<const uint8_t*>(out), pos) == 0;
    }
    printf("[fips_browser] bookmark=%s storage=%s\n", url, saved ? "fat0" : "session");
    fflush(stdout);
    BrowserTab& tab = st->tabs[st->active_tab];
    fips_strlcpy(tab.status, saved ? "Marcador guardado: " : "Marcador de sesion: ", sizeof(tab.status));
    fips_strlcat(tab.status, b.title, sizeof(tab.status));
    st->dirty = true;
    return true;
}

bool browser_write_download(const web_url_t& url, const uint8_t* data, size_t len,
                            char* path, size_t cap) noexcept {
    const char* leaf = strrchr(url.path, '/');
    if (leaf) leaf++;
    char name[81];
    size_t pos = 0;
    for (; leaf && *leaf && pos + 1 < sizeof(name); ++leaf) {
        char c = *leaf;
        bool safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_';
        name[pos] = safe || (c == '.' && pos > 0) ? c : '_';
        ++pos;
    }
    name[pos] = '\0';
    if (!pos) fips_strlcpy(name, "download.bin", sizeof(name));

    constexpr const char* kFatDownloads = "/mnt/fat0/downloads";
    if ((mkdir(kFatDownloads, 0755) == 0 || errno == EEXIST) &&
        write_download_file(kFatDownloads, name, data, len, path, cap)) return true;
    return write_download_file("/tmp", name, data, len, path, cap);
}

} // namespace fipsos::browser
