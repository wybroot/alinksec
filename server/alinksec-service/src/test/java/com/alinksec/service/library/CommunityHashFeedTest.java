package com.alinksec.service.library;

import com.alinksec.common.util.JsonUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class CommunityHashFeedTest {
    @TempDir Path dir;
    final LibraryProperties props = new LibraryProperties();
    final String revision = "1".repeat(40);
    String text = "AB".repeat(32) + "\n" + "ab".repeat(32) + "\n";
    Map<String,Object> part() {
        return new HashMap<>(Map.of("type","blob","mode","100644","path","full-hash-sha256-aa.txt",
                "sha",CommunityHashFeed.blobId(text.getBytes()),"size",text.length()));
    }
    Map<String,Object> tree = new HashMap<>(Map.of("sha",revision,"truncated",false,"tree",List.of(part())));
    int blobs;
    CommunityHashFeed feed = new CommunityHashFeed(new FeedDownload(null, props) {
        @Override public Result fetchBounded(String address, Map<String,String> headers, long limit, int timeout) throws IOException {
            assertTrue(address.startsWith("https://api.github.com/repos/romainmarcoux/malicious-hash/git/"));
            boolean blob = address.contains("/blobs/");
            if (blob) { blobs++; assertEquals(Map.of("Accept","application/vnd.github.raw+json"),headers); }
            return new Result(Files.writeString(Files.createTempFile(dir,"test",""),blob ? text : JsonUtils.write(tree)),200,"","");
        }
    }, props);

    @Test void previewAndRevisionChecksDoNotFetchFiles() {
        var snapshot = feed.inspect(null);
        assertEquals(130,snapshot.bytes());
        assertThrows(CommunityHashFeed.Failure.class,()->feed.inspect("2".repeat(40)));
        assertEquals(0,blobs);
        assertEquals(Set.of("ab".repeat(32)),feed.read(snapshot,0,false).hashes().keySet());
        assertThrows(CommunityHashFeed.Failure.class,()->feed.read(snapshot,2,true));
        text = text.replace('A','B');
        assertThrows(CommunityHashFeed.Failure.class,()->feed.read(snapshot,0,false));
    }
    @Test void rejectsIncompleteOrInvalidTree() {
        tree.put("truncated",true);
        assertThrows(CommunityHashFeed.Failure.class,()->feed.inspect(null));
        tree.put("truncated",false);
        tree.put("tree",List.of(part(),part()));
        assertThrows(CommunityHashFeed.Failure.class,()->feed.inspect(null));
        for (var change : Map.of("mode","120000","type","tree","sha","invalid","size",66,"path","full-hash-sha256-ab.txt").entrySet()) {
            var p = part(); p.put(change.getKey(),change.getValue()); tree.put("tree",List.of(p));
            assertThrows(CommunityHashFeed.Failure.class,()->feed.inspect(null));
        }
        assertEquals(0,blobs);
    }
    @Test void refusesEmptyFileIndicatorInvalidRowsAndOverCapacity() {
        props.setMaxHashes(1);
        for (String candidate:List.of("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n",
                "g".repeat(64)+"\n", "a".repeat(64)+" ", "a".repeat(64)+"\n"+"b".repeat(64)+"\n")) {
            text = candidate;
            tree.put("tree",List.of(part()));
            var snapshot = feed.inspect(null);
            assertThrows(CommunityHashFeed.Failure.class,()->feed.read(snapshot,0,false));
        }
    }
}
