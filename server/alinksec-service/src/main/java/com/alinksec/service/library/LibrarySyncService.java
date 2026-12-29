package com.alinksec.service.library;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.service.virus.VirusDbService;
import com.alinksec.service.scan.VulnMatchService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.core.JsonToken;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import java.io.*;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Serial sync jobs preserve local data and never expose credentials in status or errors. */
@Service
public class LibrarySyncService {
    private static final Logger log = LoggerFactory.getLogger(LibrarySyncService.class);
    private final LibraryProperties props;
    private final CommunityHashFeed community;
    private final AtomicBoolean previewing = new AtomicBoolean();
    private final LibraryCatalog catalog;
    private final VirusDbService virus;
    private final FeedDownload download;
    private final JdbcTemplate jdbc;
    private final VulnMatchService matcher;
    private final LibrarySchedule schedules;
    private final VendorAdvisoryService vendors;
    private final OpenCtiService opencti;
    @org.springframework.beans.factory.annotation.Autowired
    private com.alinksec.service.cluster.ClusterWork clusterWork;
    private void clustered(Runnable action) {
        if(clusterWork==null) action.run();else clusterWork.library(action);
    }
    private final AtomicBoolean busy = new AtomicBoolean();
    private final AtomicBoolean selectionQueued = new AtomicBoolean();
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> { Thread t = new Thread(r, "library-sync"); t.setDaemon(true); return t; });
    public LibrarySyncService(LibraryProperties props, LibraryCatalog catalog, VirusDbService virus, FeedDownload download, JdbcTemplate jdbc, VulnMatchService matcher, LibrarySchedule schedules) {
        this(props,catalog,virus,download,jdbc,matcher,schedules,new VendorAdvisoryProperties());
    }
    public LibrarySyncService(LibraryProperties props, LibraryCatalog catalog, VirusDbService virus, FeedDownload download,
                              JdbcTemplate jdbc, VulnMatchService matcher, LibrarySchedule schedules, VendorAdvisoryProperties nativeLimits) {
        this(props,catalog,virus,download,jdbc,matcher,schedules,nativeLimits,new OpenCtiProperties());
    }
    @org.springframework.beans.factory.annotation.Autowired
    public LibrarySyncService(LibraryProperties props,LibraryCatalog catalog,VirusDbService virus,FeedDownload download,
                              JdbcTemplate jdbc,VulnMatchService matcher,LibrarySchedule schedules,VendorAdvisoryProperties nativeLimits,OpenCtiProperties openctiLimits) {
        this.community = new CommunityHashFeed(download, props);
        this.props = props; this.catalog = catalog; this.virus = virus; this.download = download; this.jdbc = jdbc;
        this.matcher = matcher; this.schedules = schedules;
        this.vendors = new VendorAdvisoryService(catalog,download,jdbc,nativeLimits);
        this.opencti = new OpenCtiService(catalog,download,jdbc,openctiLimits);
    }
    public void recheckAssets() { worker.execute(() -> clustered(() -> matcher.matchAll(0))); }
    public void selectionChanged() {
        // The catalog already committed a durable pending marker; executor shutdown cannot lose that work.
        if(!selectionQueued.compareAndSet(false,true))return;
        try { worker.execute(()->{try{retrySelectionDelivery();}finally{selectionQueued.set(false);}}); }
        catch(RejectedExecutionException e) { selectionQueued.set(false);log.warn("Source governance delivery remains pending after executor shutdown"); }
    }
    public void retrySelectionDelivery() {
        retrySelectionDelivery(true);
    }
    private void retrySelectionDelivery(boolean signaturesAllowed) {
        clustered(()->retrySelectionDeliveryOwned(signaturesAllowed));
    }
    private void retrySelectionDeliveryOwned(boolean signaturesAllowed) {
        var pending=catalog.selectionDelivery();
        long release=((Number)pending.get("signature_release_id")).longValue(),revision=((Number)pending.get("rule_revision")).longValue();
        if(signaturesAllowed && ((Number)pending.get("signature_pending")).intValue()==1) {
            try { virus.pushToAllAgents();catalog.acknowledgeSelectionDelivery(release,revision,true,false); }
            catch(RuntimeException e) { log.warn("Source governance signature delivery deferred: {}",e.getClass().getSimpleName()); }
        }
        if(((Number)pending.get("match_pending")).intValue()==1) {
            try { matcher.matchAllForSelection();catalog.acknowledgeSelectionDelivery(release,revision,false,true); }
            catch(RuntimeException e) { log.warn("Source governance asset reassessment deferred: {}",e.getClass().getSimpleName()); }
        }
    }
    @Scheduled(fixedDelay = 86_400_000, initialDelay = 86_400_000)
    public void cleanupVersions() {
        if (busy.get()) return;
        try { clustered(()->{try {catalog.pruneSignatures();} catch(IOException failure) {throw new UncheckedIOException(failure);}}); }
        catch (Exception e) { log.warn("Library history cleanup deferred: {}", e.getClass().getSimpleName()); }
    }
    @PostConstruct public void validate() {
        Set<String> ids = new HashSet<>();
        if (props.getSources().size() > 16 || props.getMaxDownloadBytes() < 1024 || props.getMaxHashes() < 1
                || props.getMaxCvesPerImport() < 1 || props.getRetainVersions() < 2 || props.getRetainDays() < 1) throw new IllegalArgumentException("安全库容量或保留配置非法");
        for (var source : props.getSources()) {
            // The reserved namespace cannot inherit a schedule from a previously configured generic source.
            boolean publicFeed = CommunityHashFeed.TYPE.equals(source.getType());
            if (publicFeed && !LibrarySchedule.configurationIssue(source).isEmpty())
                throw new IllegalArgumentException(LibrarySchedule.configurationIssue(source));
            if (!source.getId().matches(publicFeed ? "community_sha256_v[1-9][0-9]{0,5}" : "[A-Za-z0-9-]{1,64}") || "manual".equals(source.getId()) || !ids.add(source.getId())
                    || (!publicFeed && !Set.of("hashes", "signature-zip", "malwarebazaar", "misp", "cve-json", "nvd", "opencti").contains(source.getType()) && !VendorAdvisoryAdapter.TYPES.contains(source.getType()))
                    || source.getIntervalMs() < 300_000 || source.getInitialDays() < 1 || source.getInitialDays() > 120) throw new IllegalArgumentException("安全库数据源配置非法");
            LibrarySchedule.validateInterval(source.getType(), source.getIntervalMs());
            if (VendorAdvisoryAdapter.TYPES.contains(source.getType())) vendors.validate(source);
            for (var product : source.getProducts()) {
                if (!product.getCpePrefix().matches("cpe:2\\.3:a:[^:]+:[^:]+:") || product.getName().isBlank() || product.getOs().isBlank()
                        || product.getAssetSource().isBlank() || Set.of("rpm", "dpkg").contains(product.getAssetSource())) throw new NvdProgressException("NVD 应用映射需明确软件名、系统和非发行版软件来源");
            }
        }
        recoverInterruptedRuns();
    }
    public void recoverInterruptedRuns() { clustered(this::recoverOwned); }
    private void recoverOwned() {
        String message = "服务重启中断了上次同步，将按计划重试";
        com.alinksec.service.cluster.ClusterWork.update(jdbc,"UPDATE t_security_feed_run SET status='interrupted',finished_at=?,error=? WHERE status='running'", Instant.now().toString(), message);
        com.alinksec.service.cluster.ClusterWork.update(jdbc,"UPDATE t_security_feed_state SET status='failed',failure_count=failure_count+1,error=? WHERE status='running'", message);
    }
    public Map<String,Object> preview(String id) {
        var source = schedules.source(id);
        if (!CommunityHashFeed.TYPE.equals(source.getType()) || catalog.isRetired(id))
            throw new IllegalArgumentException("该来源不可预览");
        if (!previewing.compareAndSet(false, true)) throw new IllegalArgumentException("正在读取社区清单，请稍后重试");
        try {
            var snapshot = community.inspect(null);
            int previous = communityCount(id);
            return Map.of("snapshot", snapshot.revision(), "parts", snapshot.parts().size(),
                    "bytes", snapshot.bytes(), "rows", snapshot.bytes() / 65,
                    "previous", previous, "maxHashes", props.getMaxHashes());
        } finally { previewing.set(false); }
    }
    private int communityCount(String id) {
        return jdbc.queryForObject("SELECT count(*) FROM t_security_hash WHERE source_id=?", Integer.class, id);
    }
    public boolean trigger(String id) { return triggerSnapshot(id, null); }
    public boolean triggerSnapshot(String id, String snapshot) {
        var source = schedules.source(id);
        if (CommunityHashFeed.TYPE.equals(source.getType())) {
            if (snapshot == null || !snapshot.matches("[0-9a-f]{40}")) throw new IllegalArgumentException("请先预览社区清单");
            if (catalog.isRetired(id)) throw new IllegalArgumentException("来源已退役");
        } else if (snapshot != null) throw new IllegalArgumentException("该来源不支持快照确认");
        return trigger(source, "manual", snapshot);
    }
    private boolean trigger(LibraryProperties.Source source, String triggerType, String snapshot) {
        if (snapshot == null && !schedules.effective(source).enabled()) throw new IllegalArgumentException("该远端数据源未启用");
        if (!busy.compareAndSet(false, true)) return false;
        try {
            Runnable task=()->{try {sync(source,triggerType,snapshot);} finally {busy.set(false);}};
            if(clusterWork!=null && clusterWork.enabled()) {
                if(!clusterWork.enqueueLibrary(worker,task)) {busy.set(false);return false;}
            } else worker.execute(task);
            return true;
        } catch (RuntimeException e) { busy.set(false); throw e; }
    }
    @Scheduled(fixedDelay = 60_000, initialDelay = 60_000)
    public void scheduled() {
        if (busy.get()) return;
        // A surviving replica may already be running when another worker dies.
        // Claiming the library lease first prevents recovery from interrupting a live owner.
        if(clusterWork!=null && clusterWork.enabled()
                && jdbc.queryForObject("SELECT COUNT(*) FROM t_security_feed_state WHERE status='running'",Integer.class)>0)
            recoverInterruptedRuns();
        if(opencti.hasExpired()) {
            if(!busy.compareAndSet(false,true))return;
            try{worker.execute(()->{
                try{clustered(()->{try {var result=opencti.expireNext();if(!result.isEmpty())deliverOpenCti(result);} catch(IOException failure) {throw new UncheckedIOException(failure);}});}
                catch(Exception e){log.warn("OpenCTI expiry publication deferred: type={}",e.getClass().getSimpleName());}
                finally{busy.set(false);}
            });}catch(RuntimeException e){busy.set(false);throw e;}
            return;
        }
        LibraryProperties.Source due = null;
        Instant earliest = Instant.now();
        for (var source : props.getSources()) {
            var plan = schedules.effective(source);
            if (!plan.enabled()) continue;
            var rows = jdbc.queryForList("SELECT checked_at,failure_count,status FROM t_security_feed_state WHERE source_id=?", source.getId());
            Instant next = LibrarySchedule.nextCheck(plan, rows.isEmpty() ? Map.of() : rows.get(0));
            if (VendorAdvisoryAdapter.TYPES.contains(source.getType()) && !rows.isEmpty()
                    && "success".equals(rows.get(0).get("status")) && ((Number)vendors.state(source.getId()).getOrDefault("pending_count",0)).intValue()>0)
                next=Instant.parse(rows.get(0).get("checked_at").toString()).plusSeconds(60);
            if (next.isBefore(earliest)) { due = source; earliest = next; }
        }
        if (due != null) {
            try { trigger(due, "scheduled", null); }
            catch (IllegalArgumentException ignored) { /* An administrator may have paused it since selection. */ }
        } else {
            var pending=catalog.selectionDelivery();
            if((((Number)pending.get("signature_pending")).intValue()==1 || ((Number)pending.get("match_pending")).intValue()==1)
                    && busy.compareAndSet(false,true)) {
                try { worker.execute(()->{try{retrySelectionDelivery();}finally{busy.set(false);}}); }
                catch(RuntimeException e) {busy.set(false);throw e;}
            }
        }
    }
    public void sync(LibraryProperties.Source source) { sync(source, "manual", null); }
    private void sync(LibraryProperties.Source source, String triggerType, String snapshot) {
        clustered(()->{
            if(clusterWork!=null && clusterWork.enabled()) {
                if(snapshot == null && !schedules.effective(source).enabled())return;
                if(triggerType.equals("scheduled") && !due(source))return;
                recoverOwned();
            }
            syncOwned(source,triggerType,snapshot);
        });
    }
    private boolean due(LibraryProperties.Source source) {
        var rows=jdbc.queryForList("SELECT checked_at,failure_count,status FROM t_security_feed_state WHERE source_id=?",source.getId());
        if(rows.isEmpty())return true;
        if(VendorAdvisoryAdapter.TYPES.contains(source.getType()) && rows.get(0).get("status").equals("success")
                && ((Number)vendors.state(source.getId()).getOrDefault("pending_count",0)).intValue()>0)
            return Instant.parse(rows.get(0).get("checked_at").toString()).plusSeconds(60).isBefore(Instant.now());
        return LibrarySchedule.nextCheck(schedules.effective(source),rows.get(0)).isBefore(Instant.now());
    }
    private void syncOwned(LibraryProperties.Source source,String triggerType,String snapshot) {
        String id = source.getId();
        boolean signatureAttempted=false;
        if (catalog.isRetired(id)) throw new IllegalArgumentException("来源已退役");
        long nativeBefore=VendorAdvisoryAdapter.TYPES.contains(source.getType())
                ? jdbc.queryForObject("SELECT revision FROM t_vuln_rule_state WHERE id=1",Long.class) : -1;
        com.alinksec.service.cluster.ClusterWork.update(jdbc,"""
                INSERT INTO t_security_feed_state(source_id,kind,checked_at,status) VALUES (?,?,?,'running')
                ON CONFLICT(source_id) DO UPDATE SET kind=EXCLUDED.kind,checked_at=EXCLUDED.checked_at,status='running',error=''
                """, id, source.getType(), Instant.now().toString());
        String runId = UUID.randomUUID().toString();
        com.alinksec.service.cluster.ClusterWork.update(jdbc,"INSERT INTO t_security_feed_run(id,source_id,trigger_type,started_at,status) VALUES (?,?,?,?,'running')",
                runId, id, triggerType, Instant.now().toString());
        try {
            if (!vendors.configurationIssue(source).isBlank()) throw new IllegalArgumentException("厂商来源配置与已固定身份不符");
            if(!opencti.configurationIssue(source).isEmpty())throw OpenCtiAdapter.failure(OpenCtiAdapter.Problem.SCOPE);
            if (CommunityHashFeed.TYPE.equals(source.getType())) {
                boolean automatic = "scheduled".equals(triggerType);
                if (!automatic && snapshot == null) throw new IllegalArgumentException("请先预览社区清单");
                var current = community.inspect(snapshot);
                int previous = communityCount(id);
                var prior = jdbc.queryForMap("SELECT cursor,entry_count FROM t_security_feed_state WHERE source_id=?", id);
                if (current.revision().equals(prior.get("cursor")) && previous > 0
                        && previous == ((Number)prior.get("entry_count")).intValue()) {
                    success(id, previous, current.revision(), "", "");
                    return;
                }
                var pkg = community.read(current, previous, automatic);
                if (automatic && !schedules.effective(source).enabled()) throw new IllegalArgumentException("计划已暂停");
                var result = catalog.signatures(id, pkg, true, null);
                success(id, pkg.hashes().size(), current.revision(), "", "");
                if (Boolean.TRUE.equals(result.get("changed"))) {
                    signatureAttempted = true;
                    try { pushSelectionSignatures(); }
                    catch (RuntimeException e) { log.warn("Community hashes committed; Agent delivery pending: source={}", id); }
                }
                return;
            }
            if("opencti".equals(source.getType())){
                var result=opencti.sync(source);signatureAttempted=deliverOpenCti(result);
                success(id,((Number)result.get("entryCount")).intValue(),"","","");
                return;
            }
            if (VendorAdvisoryAdapter.TYPES.contains(source.getType())) {
                int count=vendors.sync(source);
                success(id,count,"","","");
                return;
            }
            if ("nvd".equals(source.getType())) { syncNvd(source); return; }
            if ("misp".equals(source.getType())) {
                var result = catalog.signatures(id, MispAdapter.fetch(source, download, props), true, null);
                if (Boolean.TRUE.equals(result.get("changed"))) {signatureAttempted=true;pushSelectionSignatures();}
                int count = jdbc.queryForObject("SELECT count(*) FROM t_security_hash WHERE source_id=?", Integer.class, id);
                success(id, count, "", "", "");
                return;
            }
            var state = jdbc.queryForMap("SELECT * FROM t_security_feed_state WHERE source_id=?", id);
            Map<String, String> headers = new HashMap<>();
            String form = null;
            if ("malwarebazaar".equals(source.getType())) {
                if (source.getApiKey().isBlank()) throw new IllegalArgumentException("数据源认证未配置");
                headers.put("Auth-Key", source.getApiKey()); form = "query=get_recent&selector=time";
            } else {
                String etag = (String) state.get("etag"), modified = (String) state.get("last_modified");
                if (!etag.isBlank()) headers.put("If-None-Match", etag);
                if (!modified.isBlank()) headers.put("If-Modified-Since", modified);
            }
            String address = source.getUrl().isBlank() && "malwarebazaar".equals(source.getType()) ? "https://mb-api.abuse.ch/api/v1/" : source.getUrl();
            try (var fetched = download.fetch(address, headers, form)) {
                int count = 0;
                if (fetched.status() == 200) {
                    if ("cve-json".equals(source.getType())) {
                        count = catalog.cves(id, readCves(Files.newInputStream(fetched.file())));
                        matcher.matchAll(0);
                    }
                    else {
                        SignaturePackage pkg;
                        boolean replace = false;
                        if ("signature-zip".equals(source.getType())) { pkg = SignaturePackage.read(fetched.file(), props); replace = true; }
                        else if ("malwarebazaar".equals(source.getType())) pkg = malwareBazaar(fetched.file());
                        else { try (var in = Files.newInputStream(fetched.file())) { pkg = new SignaturePackage("", SignaturePackage.readHashes(in, props.getMaxHashes()), List.of()); } }
                        if (!pkg.hashes().isEmpty() || !pkg.rules().isEmpty()) {
                            var result = catalog.signatures(id, pkg, replace, null);
                            if (Boolean.TRUE.equals(result.get("changed"))) {signatureAttempted=true;pushSelectionSignatures();}
                        } else if (!"malwarebazaar".equals(source.getType())) throw new IllegalArgumentException("远端返回空特征数据，已有库保留");
                    }
                } else if (state.get("success_at") == null) throw new IllegalArgumentException("数据源首次同步不能返回 304");
                if (!"cve-json".equals(source.getType())) count = jdbc.queryForObject("SELECT (SELECT count(*) FROM t_security_hash WHERE source_id=?) + (SELECT count(*) FROM t_security_rule WHERE source_id=?)", Integer.class, id, id);
                else count = jdbc.queryForObject("SELECT count(*) FROM t_security_cve WHERE source_id=?", Integer.class, id);
                String etag = fetched.etag(), modified = fetched.modified();
                if (fetched.status() == 304) {
                    if (etag.isBlank()) etag = (String) state.get("etag");
                    if (modified.isBlank()) modified = (String) state.get("last_modified");
                }
                success(id, count, "", etag, modified);
            }
        } catch (Exception e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            if (VendorAdvisoryAdapter.TYPES.contains(source.getType()))
                com.alinksec.service.cluster.ClusterWork.update(jdbc,"UPDATE t_security_feed_state SET entry_count=(SELECT count(*) FROM t_security_cve WHERE source_id=?) WHERE source_id=?",id,id);
            // Messages from parsers/HTTP libraries may contain a URL, API key or response body.
            String message = e instanceof CommunityHashFeed.Failure || e instanceof OpenCtiAdapter.Failure ? e.getMessage() : e instanceof NvdProgressException ? e.getMessage() : e instanceof IllegalArgumentException ? "数据格式、认证或容量校验失败，已有库保留" : "远端访问或发布失败，已有库保留";
            com.alinksec.service.cluster.ClusterWork.update(jdbc,"UPDATE t_security_feed_state SET status='failed',failure_count=CASE WHEN failure_count<1000 THEN failure_count+1 ELSE 1000 END,error=? WHERE source_id=?", message, id);
            log.warn("Library sync failed: source={} type={}", id, e.getClass().getSimpleName());
        } finally {
            // A later document can fail after an earlier document committed. Recheck those changes too.
            if (nativeBefore>=0 && ("success".equals(jdbc.queryForObject("SELECT status FROM t_security_feed_state WHERE source_id=?",String.class,id))
                    || jdbc.queryForObject("SELECT revision FROM t_vuln_rule_state WHERE id=1",Long.class)!=nativeBefore)) {
                try { matcher.matchAll(0); }
                catch (Exception e) {
                    com.alinksec.service.cluster.ClusterWork.update(jdbc,"UPDATE t_security_feed_state SET status='failed',error='公告已入库，资产重新比对失败，请重新扫描',failure_count=failure_count+1 WHERE source_id=?",id);
                    log.warn("Native advisory asset recheck failed: source={} type={}",id,e.getClass().getSimpleName());
                }
            }
            var state = jdbc.queryForMap("SELECT status,entry_count,error FROM t_security_feed_state WHERE source_id=?", id);
            com.alinksec.service.cluster.ClusterWork.update(jdbc,"UPDATE t_security_feed_run SET finished_at=?,status=?,entry_count=?,error=? WHERE id=?",
                    Instant.now().toString(), state.get("status"), state.get("entry_count"), state.get("error"), runId);
            com.alinksec.service.cluster.ClusterWork.update(jdbc,"DELETE FROM t_security_feed_run WHERE source_id=? AND id NOT IN (SELECT id FROM t_security_feed_run WHERE source_id=? ORDER BY started_at DESC,id DESC LIMIT 50)", id, id);
            retrySelectionDelivery(!signatureAttempted);
        }
    }
    private void pushSelectionSignatures() {
        var pending=catalog.selectionDelivery();long release=((Number)pending.get("signature_release_id")).longValue();
        virus.pushToAllAgents();catalog.acknowledgeSelectionDelivery(release,0,true,false);
    }
    private boolean deliverOpenCti(Map<String,Object> result){
        String id=result.get("sourceId").toString();
        if(!Boolean.TRUE.equals(result.get("changed"))&&((Number)opencti.state(id).getOrDefault("delivery_deferred",0)).intValue()==0)return false;
        try{pushSelectionSignatures();opencti.deliveryDeferred(id,false);}
        catch(RuntimeException e){
            opencti.deliveryDeferred(id,true);
            log.warn("OpenCTI committed; Agent delivery deferred to push/heartbeat retry: source={}",id);
        }
        return true;
    }
    private SignaturePackage malwareBazaar(java.nio.file.Path file) throws IOException {
        JsonNode root = JsonUtils.mapper().readTree(file.toFile());
        if ("no_results".equals(root.path("query_status").asText())) return new SignaturePackage("", Map.of(), List.of());
        if (!"ok".equals(root.path("query_status").asText()) || !root.path("data").isArray()) throw new IllegalArgumentException("数据源响应非法");
        Map<String, SignaturePackage.Hash> hashes = new TreeMap<>();
        for (JsonNode item : root.path("data")) {
            String family = item.path("signature").asText("KnownHash").replaceAll("[^A-Za-z0-9._-]", "_");
            if (family.isEmpty()) family = "KnownHash";
            var hash = SignaturePackage.checkedHash(item.path("sha256_hash").asText(), "MalwareBazaar." + family.substring(0, Math.min(200, family.length())), 4);
            hashes.put(hash.sha256(), hash);
            if (hashes.size() > props.getMaxHashes()) throw new IllegalArgumentException("哈希数超过上限");
        }
        return new SignaturePackage("", hashes, List.of());
    }
    public List<JsonNode> readCves(InputStream input) throws IOException {
        List<JsonNode> documents = new ArrayList<>();
        try (input; var parser = JsonUtils.mapper().getFactory().createParser(input)) {
            if (parser.nextToken() != JsonToken.START_ARRAY) throw new IllegalArgumentException("漏洞文件必须是 JSON 数组");
            while (parser.nextToken() != JsonToken.END_ARRAY) {
                if (parser.currentToken() != JsonToken.START_OBJECT || documents.size() >= props.getMaxCvesPerImport()) throw new IllegalArgumentException("漏洞文件格式或数量非法");
                JsonNode document = JsonUtils.mapper().readTree(parser);
                LibraryCatalog.validateCve(document); documents.add(document);
            }
            if (parser.nextToken() != null || documents.isEmpty()) throw new IllegalArgumentException("拒绝空或非法漏洞文件");
        }
        return documents;
    }
    private static final class WindowCapacity extends Exception {}
    private static final class NvdProgressException extends IllegalArgumentException {
        NvdProgressException(String message) { super(message); }
    }
    private static final class NvdBudget {
        int requests; long bytes; long lastRequest; final long deadline=System.nanoTime()+TimeUnit.MINUTES.toNanos(5);
    }
    private void syncNvd(LibraryProperties.Source source) throws Exception {
        var state=jdbc.queryForMap("SELECT * FROM t_security_feed_state WHERE source_id=?",source.getId());
        String cursor=(String)state.get("cursor");
        Instant now=Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MILLIS);
        Instant start=cursor.isBlank()?now.minus(Duration.ofDays(source.getInitialDays())):Instant.parse(cursor).minusSeconds(120);
        Instant end=now.isBefore(start.plus(Duration.ofDays(119)))?now:start.plus(Duration.ofDays(119));
        long hint=((Number)state.get("nvd_window_seconds")).longValue();
        if (hint>0 && start.plusSeconds(hint).isBefore(end)) end=start.plusSeconds(hint);
        if (!cursor.isBlank() && !end.isAfter(Instant.parse(cursor))) end=Instant.parse(cursor).plusSeconds(1);
        if (end.isAfter(now) || !end.isAfter(start)) throw new NvdProgressException("NVD 游标日期无效");
        var budget=new NvdBudget();
        while (true) {
            try {
                List<JsonNode> documents=fetchNvdWindow(source,start,end,budget);
                catalog.cveWindow(source.getId(),documents,end);
                long next=Math.min(Duration.ofDays(119).toSeconds(),Math.max(121,Duration.between(start,end).toSeconds()*2));
                com.alinksec.service.cluster.ClusterWork.update(jdbc,"UPDATE t_security_feed_state SET nvd_window_seconds=? WHERE source_id=?",next,source.getId());
                int count=jdbc.queryForObject("SELECT count(*) FROM t_security_cve WHERE source_id=?",Integer.class,source.getId());
                success(source.getId(),count,end.toString(),"","");
                // Matching may be retried independently; a committed complete window remains committed.
                if (!documents.isEmpty()) recheckAssets();
                return;
            } catch (WindowCapacity e) {
                long currentSeconds=Duration.between(start,end).toSeconds();
                // Two-minute overlap must not consume the entire window and stall progress.
                if (currentSeconds<=121) throw new NvdProgressException("NVD 最小推进窗口仍超过容量，请人工缩小导入范围");
                long seconds=Math.max(121,currentSeconds/2);
                end=start.plusSeconds(seconds);
                com.alinksec.service.cluster.ClusterWork.update(jdbc,"UPDATE t_security_feed_state SET nvd_window_seconds=? WHERE source_id=?",seconds,source.getId());
                if (budget.bytes>=props.getMaxDownloadBytes() || budget.requests>=64) throw new NvdProgressException("NVD 本次访问预算已用尽，下次继续较小窗口");
            }
        }
    }
    private List<JsonNode> fetchNvdWindow(LibraryProperties.Source source,Instant start,Instant end,NvdBudget budget) throws Exception {
        String endpoint=source.getUrl().isBlank()?"https://services.nvd.nist.gov/rest/json/cves/2.0/":source.getUrl();
        String filter="lastModStartDate="+encode(start.toString())+"&lastModEndDate="+encode(end.toString());
        Map<String,String> headers=source.getApiKey().isBlank()?Map.of():Map.of("apiKey",source.getApiKey());
        List<JsonNode> documents=new ArrayList<>(); Set<String> ids=new HashSet<>();
        int index=0,total=-1;
        do {
            if (System.nanoTime()>budget.deadline) throw new NvdProgressException("NVD 同步达到五分钟预算，下次继续");
            if (++budget.requests>64) throw new NvdProgressException("NVD 请求数超过本次预算");
            long delay=source.getApiKey().isBlank()?6000:700;
            if (budget.lastRequest>0) {
                long wait=delay-TimeUnit.NANOSECONDS.toMillis(System.nanoTime()-budget.lastRequest);
                if (wait>0) Thread.sleep(wait);
            }
            budget.lastRequest=System.nanoTime();
            try (var fetched=download.fetch(endpoint+(endpoint.contains("?")?"&":"?")+filter+"&resultsPerPage=200&startIndex="+index,headers,null)) {
                if (fetched.status()!=200) throw new NvdProgressException("NVD 分页响应状态非法");
                budget.bytes+=Files.size(fetched.file());
                if (budget.bytes>props.getMaxDownloadBytes()) throw new WindowCapacity();
                JsonNode root=JsonUtils.mapper().readTree(fetched.file().toFile());
                if (!root.path("vulnerabilities").isArray() || !root.path("totalResults").canConvertToInt()
                        || !root.path("totalResults").isIntegralNumber() || !root.path("startIndex").isIntegralNumber()
                        || root.path("startIndex").asInt(-1)!=index) throw new NvdProgressException("NVD 分页响应非法");
                int pageTotal=root.path("totalResults").asInt(-1);
                if (pageTotal<0 || (total>=0 && pageTotal!=total)) throw new NvdProgressException("NVD 分页总数变化，保留游标后重试");
                total=pageTotal;
                if (total>props.getMaxCvesPerImport()) throw new WindowCapacity();
                JsonNode page=root.path("vulnerabilities");
                if (page.size()>200 || (page.isEmpty() && index<total) || index+page.size()>total)
                    throw new NvdProgressException("NVD 分页不完整");
                for (JsonNode item:page) {
                    JsonNode document=NvdAdapter.normalize(item.path("cve"),source.getProducts());
                    LibraryCatalog.validateCve(document);
                    if (!ids.add(document.path("cve_id").asText())) throw new NvdProgressException("NVD 分页存在重复公告");
                    documents.add(document);
                }
                index+=page.size();
            }
        } while(index<total);
        return documents;
    }
    public Map<String,Object> retireSource(String id,Long actor,String note) throws IOException {
        if (!busy.compareAndSet(false,true)) throw new IllegalArgumentException("同步正在执行，请完成后再退役来源");
        try {
            var result=catalog.retire(id,actor,note);
            Runnable followUp = () -> {
                try { if (Boolean.TRUE.equals(result.get("changed"))) virus.pushToAllAgents(); }
                catch (RuntimeException e) { log.warn("Retirement committed; signature delivery deferred to heartbeat/push retry: source={}",id); }
                recheckAssets();
            };
            if (org.springframework.transaction.support.TransactionSynchronizationManager.isSynchronizationActive()) {
                org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                        new org.springframework.transaction.support.TransactionSynchronization() {
                            @Override
                            public void afterCommit() {
                                followUp.run();
                            }
                        });
            } else {
                followUp.run();
            }
            return result;
        } finally { busy.set(false); }
    }
    private static String encode(String text) { return URLEncoder.encode(text, StandardCharsets.UTF_8); }
    private void success(String id, int count, String cursor, String etag, String modified) {
        com.alinksec.service.cluster.ClusterWork.update(jdbc,"""
                UPDATE t_security_feed_state SET status='success',failure_count=0,error='',success_at=?,entry_count=?,
                cursor=?,etag=?,last_modified=? WHERE source_id=?
                """, Instant.now().toString(), count, cursor, etag, modified, id);
    }
    public Map<String, Object> status() {
        List<Map<String, Object>> sources = new ArrayList<>();
        for (var source : props.getSources()) {
            Map<String, Object> row = new LinkedHashMap<>();
            var plan = schedules.effective(source);
            row.put("id", source.getId()); row.put("type", source.getType()); row.put("enabled", plan.enabled()); row.put("intervalMs", plan.intervalMs());
            row.put("scheduleOverridden", plan.overridden()); row.put("minIntervalMs", LibrarySchedule.minimumInterval(source.getType()));
            row.put("retired",catalog.isRetired(source.getId()));
            String nativeIssue=vendors.configurationIssue(source);
            if(nativeIssue.isBlank())nativeIssue=opencti.configurationIssue(source);
            row.put("configurationIssue", nativeIssue.isBlank() ? LibrarySchedule.configurationIssue(source) : nativeIssue);
            var states = jdbc.queryForList("SELECT checked_at,success_at,status,error,entry_count,cursor,failure_count,nvd_window_seconds FROM t_security_feed_state WHERE source_id=?", source.getId());
            if (!states.isEmpty()) row.putAll(states.get(0)); else row.put("status", "never");
            boolean catchingUp=false;
            if ("nvd".equals(source.getType()) && row.get("cursor") instanceof String checkpoint && !checkpoint.isBlank()) {
                try { catchingUp=Instant.parse(checkpoint).isBefore(Instant.now().minusSeconds(120)); }
                catch (java.time.DateTimeException ignored) { catchingUp=true; }
            }
            if (VendorAdvisoryAdapter.TYPES.contains(source.getType())) {
                Map<String,Object> nativeState=vendors.state(source.getId());
                row.put("nativeAdvisories",nativeState);
                catchingUp=((Number)nativeState.getOrDefault("pending_count",0)).intValue()>0;
            }
            if("opencti".equals(source.getType()))row.put("nativeOpenCti",opencti.state(source.getId()));
            row.put("catchingUp",catchingUp);
            Object last = row.get("success_at");
            row.put("stale", last == null || Instant.parse((String) last).plusMillis(plan.intervalMs() * 2).isBefore(Instant.now()));
            row.put("nextCheckAt", plan.enabled() ? LibrarySchedule.nextCheck(plan, row).toString() : null);
            if (plan.enabled() && VendorAdvisoryAdapter.TYPES.contains(source.getType()) && catchingUp && "success".equals(row.get("status")))
                row.put("nextCheckAt",Instant.parse(row.get("checked_at").toString()).plusSeconds(60).toString());
            row.put("retryDelayMs", LibrarySchedule.delay(plan, row.get("failure_count") instanceof Number count ? count.intValue() : 0));
            row.put("coverage", CommunityHashFeed.TYPE.equals(source.getType()) ? "community-snapshot" : "malwarebazaar".equals(source.getType()) ? "recent-60m" : "nvd".equals(source.getType()) ? "modified-window" : Set.of("misp","opencti").contains(source.getType()) ? "curated-snapshot" : "configured-feed");
            sources.add(row);
        }
        var virusRows = jdbc.queryForList("SELECT db_version,hash_count,rule_count,imported_at,size,content_sha256,delta_base_version,delta_size FROM t_virus_db ORDER BY id DESC LIMIT 1");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("sources", sources); result.put("running", busy.get()); result.put("storage", props.getStorage().getBackend());
        result.put("signature", virusRows.isEmpty() ? Map.of() : virusRows.get(0));
        result.put("cveCount", jdbc.queryForObject("SELECT count(*) FROM t_cve_db", Integer.class));
        var counts=jdbc.queryForMap("SELECT count(*) AS total FROM t_cve_db WHERE rule_source_id<>''");
        // Count the selected validated source without loading the entire CVE corpus into memory.
        counts.put("matchable",jdbc.queryForObject("SELECT count(*) FROM t_cve_db c JOIN t_security_cve s ON s.cve_id=c.cve_id AND s.source_id=c.rule_source_id WHERE c.rule_status='active' AND s.matchable=1",Integer.class));
        result.put("withdrawnCveCount",jdbc.queryForObject("SELECT count(*) FROM t_cve_db WHERE rule_status<>'active'",Integer.class));
        var governanceSources=catalog.governanceSources();
        Set<String> nativeIndicatorSources=new HashSet<>(jdbc.queryForList("SELECT source_id FROM t_opencti_source",String.class));
        for(var row:governanceSources)row.put("nativeOpenCti",nativeIndicatorSources.contains(row.get("id")));
        result.put("governanceSources",governanceSources);
        result.put("selectionDelivery",catalog.selectionDelivery());
        result.put("managedCveCount", counts.get("total")); result.put("matchableCveCount", counts.get("matchable"));
        result.put("unattributedCveCount", jdbc.queryForObject("SELECT count(*) FROM t_cve_db WHERE rule_source_id='' OR rule_digest=''", Long.class));
        result.put("manualSignature", jdbc.queryForObject("SELECT count(*) FROM t_security_hash WHERE source_id='manual'", Integer.class));
        return result;
    }
    public VendorAdvisoryService nativeAdvisories(String id) {
        var source=schedules.source(id);
        if (!VendorAdvisoryAdapter.TYPES.contains(source.getType())) throw new IllegalArgumentException("该来源不是厂商原生公告");
        return vendors;
    }
    public List<Map<String, Object>> history(String id) {
        schedules.source(id);
        return jdbc.queryForList("SELECT id,trigger_type,started_at,finished_at,status,entry_count,error FROM t_security_feed_run WHERE source_id=? ORDER BY started_at DESC,id DESC LIMIT 50", id);
    }
    public OpenCtiService nativeOpenCti(String id){
        if(jdbc.queryForObject("SELECT count(*) FROM t_opencti_source WHERE source_id=?",Long.class,id)>0)return opencti;
        if(!"opencti".equals(schedules.source(id).getType()))throw new IllegalArgumentException("该来源不是 OpenCTI 原生指标");
        return opencti;
    }
    @PreDestroy public void close() { worker.shutdownNow(); }
}
