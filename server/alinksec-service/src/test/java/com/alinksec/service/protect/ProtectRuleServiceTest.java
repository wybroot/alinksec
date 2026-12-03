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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class ProtectRuleServiceTest {

    @Test
    void dispatchActionKillRejectsNonPositiveOverflowAndNumericLikeTargets() {
        CommandService commandService = mock(CommandService.class);
        ProtectRuleService service = new ProtectRuleService(
                mock(JdbcTemplate.class), commandService, mock(PolicyStoreService.class));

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
                mock(JdbcTemplate.class), commandService, mock(PolicyStoreService.class));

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
        }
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
