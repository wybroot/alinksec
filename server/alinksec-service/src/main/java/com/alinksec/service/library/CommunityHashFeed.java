package com.alinksec.service.library;

import com.alinksec.common.util.JsonUtils;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.regex.Pattern;

/** Public file indicators only. Never follow URLs supplied by the repository. */
final class CommunityHashFeed {
    static final String TYPE = "community-sha256";
    private static final String API = "https://api.github.com/repos/romainmarcoux/malicious-hash/git/";
    private static final String PREFIX = "full-hash-sha256-";
    private static final int PART_BYTES = 131072 * 65;
    private static final Pattern OBJECT = Pattern.compile("[0-9a-f]{40}");
    private static final Pattern HASH = Pattern.compile("[a-fA-F0-9]{64}");
    private static final String EMPTY_FILE = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private final FeedDownload download;
    private final LibraryProperties props;
    CommunityHashFeed(FeedDownload download, LibraryProperties props) {
        this.download = download;
        this.props = props;
    }
    record Part(String sha, int size) {}
    record Snapshot(String revision, List<Part> parts, int bytes) {}
    static final class Failure extends IllegalArgumentException {
        private Failure(String message) { super(message); }
    }
    private static Failure invalid() {
        return new Failure("社区清单不完整、格式变化或校验失败，未替换已有数据");
    }
    private byte[] fetch(String path, String accept, int limit) {
        try (var response = download.fetchBounded(API + path, Map.of("Accept", accept), limit, 30000)) {
            if (response.status() != 200 || Files.size(response.file()) > limit) throw invalid();
            return Files.readAllBytes(response.file());
        } catch (IOException | IllegalArgumentException e) {
            if (e instanceof Failure failure) throw failure;
            throw new Failure("无法读取社区清单，请检查服务端到 api.github.com 的 HTTPS 连接及访问配额，稍后重试");
        }
    }
    Snapshot inspect(String expected) {
        byte[] metadata = fetch("trees/main?recursive=1", "application/vnd.github+json", 256 * 1024);
        JsonNode tree;
        try {
            tree = JsonUtils.mapper().reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY).readTree(metadata);
        } catch (IOException e) { throw invalid(); }
        if (tree == null || !tree.path("truncated").isBoolean() || tree.path("truncated").booleanValue()
                || !tree.path("tree").isArray() || !OBJECT.matcher(tree.path("sha").asText()).matches()) throw invalid();
        String revision = tree.path("sha").asText();
        if (expected != null && !expected.equals(revision)) throw new Failure("上游快照已变化，请重新预览并确认");
        var parts = new ArrayList<Part>();
        int bytes = 0;
        for (JsonNode item : tree.path("tree")) {
            if (!item.path("path").isTextual()) throw invalid();
            String path = item.path("path").asText();
            if (!path.startsWith("full-hash-sha256")) continue;
            // Git returns entries in order. The provider splits at 131072 LF-terminated records.
            int index = parts.size();
            if (index >= 4 || !path.equals(PREFIX + "a" + (char)('a' + index) + ".txt")
                    || index > 0 && parts.get(index - 1).size() != PART_BYTES
                    || !"blob".equals(item.path("type").asText()) || !"100644".equals(item.path("mode").asText())
                    || !OBJECT.matcher(item.path("sha").asText()).matches()
                    || !item.path("size").isIntegralNumber() || !item.path("size").canConvertToInt()) throw invalid();
            int size = item.path("size").intValue();
            if (size < 65 || size > PART_BYTES || size % 65 != 0) throw invalid();
            bytes += size;
            if (bytes > props.getMaxDownloadBytes()) throw new Failure("社区清单超过部署下载上限，请检查安全库配置");
            parts.add(new Part(item.path("sha").asText(), size));
        }
        if (parts.isEmpty()) throw invalid();
        return new Snapshot(revision, List.copyOf(parts), bytes);
    }
    SignaturePackage read(Snapshot snapshot, int previous, boolean scheduled) {
        // Populate both database indexes in key order to avoid random SQLite page writes.
        Map<String, SignaturePackage.Hash> hashes = new TreeMap<>();
        for (Part part : snapshot.parts()) {
            byte[] data = fetch("blobs/" + part.sha(), "application/vnd.github.raw+json", part.size());
            if (data.length != part.size() || !blobId(data).equals(part.sha())) throw invalid();
            for (int pos = 0; pos < data.length; pos += 65) {
                String hash = new String(data, pos, 64, StandardCharsets.US_ASCII).toLowerCase(Locale.ROOT);
                if (data[pos + 64] != '\n' || !HASH.matcher(hash).matches() || EMPTY_FILE.equals(hash)) throw invalid();
                hashes.put(hash, new SignaturePackage.Hash(hash, "Community.SHA256", 3));
                if (hashes.size() > props.getMaxHashes()) throw new Failure("社区清单去重后超过哈希容量，已有库保留");
            }
        }
        if (scheduled && 5L * hashes.size() < 4L * previous)
            throw new Failure("社区哈希减少超过 20%，已暂停本次替换，请人工预览核对");
        return new SignaturePackage("", hashes, List.of());
    }
    // Git object consistency only. This does not authenticate or endorse the upstream indicators.
    static String blobId(byte[] data) {
        try {
            var digest = MessageDigest.getInstance("SHA-1");
            digest.update(("blob " + data.length + "\0").getBytes(StandardCharsets.US_ASCII));
            return HexFormat.of().formatHex(digest.digest(data));
        } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
