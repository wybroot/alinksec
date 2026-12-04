package com.alinksec.service.protect;

import com.alinksec.proto.CmdProtectAction;
import com.alinksec.proto.Command;
import com.alinksec.service.command.CommandService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class ProtectRuleServiceTest {

    private static JdbcTemplate mockCapableAgentJdbc(long createTimeMs, String exe) {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.queryForList(contains("FROM t_agent"), eq("agent-1")))
                .thenReturn(List.of(java.util.Map.of("status", 1, "deleted", false, "process_action_contract", 1)));
        when(jdbc.queryForList(contains("FROM t_asset_process"), eq("agent-1"), anyInt()))
                .thenReturn(createTimeMs > 0
                        ? List.of(java.util.Map.of("create_time_ms", createTimeMs, "exe", exe))
                        : List.of());
        return jdbc;
    }

    @Test
    void dispatchActionKillRejectsNonPositiveOverflowAndNumericLikeTargets() {
        CommandService commandService = mock(CommandService.class);
        ProtectRuleService service = new ProtectRuleService(
                mockCapableAgentJdbc(1700000000000L, "/usr/bin/malware"), commandService, mock(PolicyStoreService.class));

        List<String> invalidTargets = List.of(
                "",
                "   ",
                "0",
                "-0",
                "00",
                "0123",
                "-1",
                "-42",
                "-2147483648",
                "-2147483649",
                "2147483648",
                "99999999999999999999",
                "+1",
                "0x10",
                "1.5",
                "123abc",
                "123\n",
                "123\0",
                "malware.exe",
                "./malware",
                "/",
                "///",
                "C:\\",
                "C:/",
                "\\\\"
        );

        assertThrows(IllegalArgumentException.class,
                () -> service.dispatchAction("agent-1", "kill", null, "test", 7L));
        for (String target : invalidTargets) {
            assertThrows(IllegalArgumentException.class,
                    () -> service.dispatchAction("agent-1", "kill", target, "test", 7L),
                    "expected rejection for target: " + target);
        }
        verifyNoInteractions(commandService);
    }

    @Test
    void dispatchActionKillAcceptsPositiveInt32PidsAndExplicitAbsolutePaths() {
        CommandService commandService = mock(CommandService.class);
        when(commandService.dispatch(eq("agent-1"), any(Command.Builder.class), eq(7L)))
                .thenReturn("cmd-1", "cmd-2", "cmd-3", "cmd-4", "cmd-5", "cmd-6", "cmd-7");
        ProtectRuleService service = new ProtectRuleService(
                mockCapableAgentJdbc(1700000001234L, "/usr/bin/malware"), commandService, mock(PolicyStoreService.class));

        List<String[]> validCases = List.of(
                new String[]{"1", "1"},
                new String[]{" 4242 ", "4242"},
                new String[]{"2147483647", "2147483647"},
                new String[]{"/usr/bin/malware", "/usr/bin/malware"},
                new String[]{" C:\\Temp\\malware.exe ", "C:\\Temp\\malware.exe"},
                new String[]{"C:/Temp/malware.exe", "C:/Temp/malware.exe"},
                new String[]{"\\\\server\\share\\malware.exe", "\\\\server\\share\\malware.exe"}
        );

        for (String[] pair : validCases) {
            service.dispatchAction("agent-1", "kill", pair[0], "manual", 7L);
        }

        ArgumentCaptor<Command.Builder> captor = ArgumentCaptor.forClass(Command.Builder.class);
        verify(commandService, org.mockito.Mockito.times(validCases.size()))
                .dispatch(eq("agent-1"), captor.capture(), eq(7L));
        List<Command.Builder> captured = captor.getAllValues();
        for (int i = 0; i < validCases.size(); i++) {
            CmdProtectAction action = captured.get(i).getProtectAction();
            assertEquals(CmdProtectAction.Action.KILL_PROCESS, action.getAction());
            assertEquals(validCases.get(i)[1], action.getTarget());
            assertEquals(1, action.getProcessActionContract());
            assertTrue(action.getDispatchDeadlineUnixMs() > System.currentTimeMillis());
            if (i < 3) {
                assertEquals(1700000001234L, action.getProcessCreateTimeMs());
                assertEquals("/usr/bin/malware", action.getProcessExe());
            } else {
                assertEquals(0L, action.getProcessCreateTimeMs());
                assertEquals(validCases.get(i)[1], action.getProcessExe());
            }
        }
    }

    @Test
    void dispatchActionKillRequiresContractMissingSnapshotRejectsMismatchAndBoundsDeadline() {
        CommandService commandService = mock(CommandService.class);

        // Legacy Agent without process_action_contract=1 is rejected.
        JdbcTemplate legacyJdbc = mock(JdbcTemplate.class);
        when(legacyJdbc.queryForList(contains("FROM t_agent"), eq("legacy-agent")))
                .thenReturn(List.of(java.util.Map.of("status", 1, "deleted", false, "process_action_contract", 0)));
        ProtectRuleService legacyService = new ProtectRuleService(legacyJdbc, commandService, mock(PolicyStoreService.class));
        assertThrows(IllegalArgumentException.class,
                () -> legacyService.dispatchAction("legacy-agent", "kill", "4242", "manual", 7L, 1700000001234L, null, 60));

        // PID without processCreateTimeMs and without t_asset_process row is rejected.
        ProtectRuleService noSnapService = new ProtectRuleService(
                mockCapableAgentJdbc(0L, ""), commandService, mock(PolicyStoreService.class));
        assertThrows(IllegalArgumentException.class,
                () -> noSnapService.dispatchAction("agent-1", "kill", "4242", "manual", 7L));

        // Explicit processCreateTimeMs disagreeing with latest observed snapshot is rejected.
        ProtectRuleService snapService = new ProtectRuleService(
                mockCapableAgentJdbc(1700000009999L, "/usr/bin/other"), commandService, mock(PolicyStoreService.class));
        assertThrows(IllegalArgumentException.class,
                () -> snapService.dispatchAction("agent-1", "kill", "4242", "manual", 7L, 1700000001234L, "/usr/bin/other", 60));

        // Out-of-range deadlineSec is rejected.
        assertThrows(IllegalArgumentException.class,
                () -> snapService.dispatchAction("agent-1", "kill", "4242", "manual", 7L, 1700000009999L, null, 5));
        assertThrows(IllegalArgumentException.class,
                () -> snapService.dispatchAction("agent-1", "kill", "4242", "manual", 7L, 1700000009999L, null, 901));

        verifyNoInteractions(commandService);
    }

    @Test
    void dispatchActionIsolateAndRestoreAllowEmptyTarget() {
        CommandService commandService = mock(CommandService.class);
        when(commandService.dispatch(eq("agent-1"), any(Command.Builder.class), eq(7L)))
                .thenReturn("cmd-iso", "cmd-res");
        ProtectRuleService service = new ProtectRuleService(
                mock(JdbcTemplate.class), commandService, mock(PolicyStoreService.class));

        assertEquals("cmd-iso", service.dispatchAction("agent-1", "isolate", "", "manual", 7L));
        assertEquals("cmd-res", service.dispatchAction("agent-1", "restore", null, "manual", 7L));
    }
}
