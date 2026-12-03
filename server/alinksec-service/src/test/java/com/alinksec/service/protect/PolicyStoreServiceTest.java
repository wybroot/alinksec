package com.alinksec.service.protect;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.service.command.CommandService;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class PolicyStoreServiceTest {
    @Test
    void aggregatesTypedProtectionRulesAndKeepsDisabledRulesForHotUpdates() {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.queryForList(contains("type IN"))).thenReturn(List.of(
                Map.of("rule_id","PR-0002","name","file","type","file_integrity","match","{\"paths\":[\"/etc/passwd\"]}","actions","[\"alert\"]","severity",3,"enabled",false),
                Map.of("rule_id","PR-0003","name","SSH","type","login","match","{\"ssh_ports\":[22]}","actions","[\"alert\"]","severity",3,"enabled",true)));
        when(jdbc.queryForObject(startsWith("UPDATE t_policy_state"), eq(Long.class), anyString())).thenReturn(2L);
        when(jdbc.queryForMap(startsWith("SELECT version"))).thenReturn(Map.of("version",2L,"content","{}"));
        new PolicyStoreService(jdbc,mock(CommandService.class)).rebuild();
        var snapshot = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(jdbc).queryForObject(startsWith("UPDATE t_policy_state"),eq(Long.class),snapshot.capture());
        var json = JsonUtils.read(snapshot.getValue());
        assertEquals("PR-0002",json.path("file_rules").get(0).path("id").asText());
        assertFalse(json.path("file_rules").get(0).path("enabled").asBoolean());
        assertEquals("PR-0003",json.path("login_rules").get(0).path("id").asText());
        assertTrue(json.path("process_rules").isArray());
    }

    @Test
    void emitsIndependentSwitchesAndResponsesForDecoyAndBehaviorRules() {
        record Case(boolean decoyEnabled, String decoyActions, String wantDecoyResp,
                    boolean rateEnabled, String rateActions, String wantRateResp) {}

        var cases = List.of(
                new Case(true, "[\"kill\",\"isolate_host\"]", "kill_and_isolate", false, "[\"alert\"]", "alert_only"),
                new Case(false, "[\"kill\",\"isolate_host\"]", "kill_and_isolate", true, "[\"alert\"]", "alert_only"),
                new Case(false, "[\"alert\"]", "alert_only", false, "[\"kill\"]", "kill"),
                new Case(true, "[\"alert\"]", "alert_only", true, "[\"kill\",\"isolate_host\"]", "kill_and_isolate")
        );

        for (Case tc : cases) {
            JdbcTemplate jdbc = mock(JdbcTemplate.class);
            when(jdbc.queryForList(contains("WHERE rule_id IN ('PR-0010', 'PR-0011')"))).thenReturn(List.of(
                    Map.of("rule_id", "PR-0010",
                            "match", "{\"dirs\":[\"/srv\"],\"count_per_dir\":4,\"exclude_exes\":[]}",
                            "actions", tc.decoyActions(),
                            "enabled", tc.decoyEnabled()),
                    Map.of("rule_id", "PR-0011",
                            "match", "{\"rate_window_sec\":10,\"rate_threshold\":25,\"ext_change_ratio\":0.8}",
                            "actions", tc.rateActions(),
                            "enabled", tc.rateEnabled())
            ));
            when(jdbc.queryForList(contains("type IN"))).thenReturn(List.of());
            when(jdbc.queryForObject(startsWith("UPDATE t_policy_state"), eq(Long.class), anyString())).thenReturn(3L);
            when(jdbc.queryForMap(startsWith("SELECT version"))).thenReturn(Map.of("version", 3L, "content", "{}"));

            new PolicyStoreService(jdbc, mock(CommandService.class)).rebuild();
            var snapshot = org.mockito.ArgumentCaptor.forClass(String.class);
            verify(jdbc).queryForObject(startsWith("UPDATE t_policy_state"), eq(Long.class), snapshot.capture());
            var decoy = JsonUtils.read(snapshot.getValue()).path("decoy");

            assertEquals(tc.decoyEnabled(), decoy.path("enabled").asBoolean());
            assertEquals(tc.wantDecoyResp(), decoy.path("response").asText());
            assertEquals(tc.rateEnabled(), decoy.path("rate_enabled").asBoolean());
            assertEquals(tc.wantRateResp(), decoy.path("rate_response").asText());
            assertEquals(25, decoy.path("rate_threshold").asInt());
        }
    }
}
