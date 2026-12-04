package com.alinksec.gateway.rest;

import com.alinksec.proto.Command;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.protect.EngineStatusService;
import com.alinksec.service.protect.FileWatchService;
import com.alinksec.service.protect.PolicyStoreService;
import com.alinksec.service.protect.ProtectRuleService;
import com.alinksec.service.protect.ProtectionStatusService;
import com.alinksec.service.protect.WindowsLoginService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ProtectControllerTest {

    private MockMvc buildMvc(CommandService commandService) {
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.queryForList(contains("FROM t_agent"), eq("a1")))
                .thenReturn(List.of(java.util.Map.of("status", 1, "deleted", false, "process_action_contract", 1)));
        when(jdbc.queryForList(contains("FROM t_asset_process"), eq("a1"), anyInt()))
                .thenReturn(List.of(java.util.Map.of("create_time_ms", 1700000004242L, "exe", "/tmp/evil")));
        ProtectRuleService ruleService = new ProtectRuleService(
                jdbc, commandService, mock(PolicyStoreService.class));
        ProtectController controller = new ProtectController(
                mock(JdbcTemplate.class),
                ruleService,
                mock(WindowsLoginService.class),
                mock(FileWatchService.class),
                mock(EngineStatusService.class),
                mock(ProtectionStatusService.class));
        return MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new RestExceptionHandler())
                .build();
    }

    @Test
    void killActionRejectsNonPositiveAndMalformedTargetsWith400AndNoDispatch() throws Exception {
        CommandService commandService = mock(CommandService.class);
        MockMvc mvc = buildMvc(commandService);

        List<String> invalidPayloads = List.of(
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":0}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":-1}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"0\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"-1\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"-2147483648\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"2147483648\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"99999999999999999999\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"123abc\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":1.5}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":{}}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":4242,\"processCreateTimeMs\":\"bad\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":4242,\"deadlineSec\":5}"
        );

        for (String payload : invalidPayloads) {
            mvc.perform(post("/api/protect/actions")
                            .requestAttr("uid", 7L)
                            .requestAttr("username", "operator")
                            .contentType("application/json")
                            .content(payload))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value(org.hamcrest.Matchers.not(0)));
        }
        verifyNoInteractions(commandService);
    }

    @Test
    void killActionAcceptsValidPidAndAbsolutePaths() throws Exception {
        CommandService commandService = mock(CommandService.class);
        when(commandService.dispatch(eq("a1"), any(Command.Builder.class), eq(7L)))
                .thenReturn("cmd-1", "cmd-2", "cmd-3", "cmd-4");
        MockMvc mvc = buildMvc(commandService);

        List<String> validPayloads = List.of(
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"4242\",\"reason\":\"manual\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":4242,\"reason\":\"manual\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"/tmp/evil\",\"reason\":\"manual\"}",
                "{\"agentId\":\"a1\",\"action\":\"kill\",\"target\":\"C:\\\\Temp\\\\evil.exe\",\"reason\":\"manual\"}"
        );

        for (String payload : validPayloads) {
            mvc.perform(post("/api/protect/actions")
                            .requestAttr("uid", 7L)
                            .requestAttr("username", "operator")
                            .contentType("application/json")
                            .content(payload))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.code").value(0))
                    .andExpect(jsonPath("$.data.dispatched").value(true));
        }

        ArgumentCaptor<Command.Builder> captor = ArgumentCaptor.forClass(Command.Builder.class);
        verify(commandService, times(4)).dispatch(eq("a1"), captor.capture(), eq(7L));
        List<Command.Builder> dispatched = captor.getAllValues();
        assertEquals("4242", dispatched.get(0).getProtectAction().getTarget());
        assertEquals(1700000004242L, dispatched.get(0).getProtectAction().getProcessCreateTimeMs());
        assertEquals(1, dispatched.get(0).getProtectAction().getProcessActionContract());
        assertEquals("4242", dispatched.get(1).getProtectAction().getTarget());
        assertEquals("/tmp/evil", dispatched.get(2).getProtectAction().getTarget());
        assertEquals("C:\\Temp\\evil.exe", dispatched.get(3).getProtectAction().getTarget());
    }
}
