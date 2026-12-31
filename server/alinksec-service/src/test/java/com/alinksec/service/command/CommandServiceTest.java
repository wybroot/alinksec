package com.alinksec.service.command;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.CmdAgentUpgrade;
import com.alinksec.proto.CmdCollectNow;
import com.alinksec.proto.CmdPolicySync;
import com.alinksec.proto.CmdProtectAction;
import com.alinksec.proto.Command;
import com.alinksec.proto.RptAck;
import com.alinksec.service.download.AgentDownloadTokenService;
import com.alinksec.service.config.AlinkSecProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CommandServiceTest {

    @Mock private CommandRepository repository;
    @Mock private CommandSender sender;
    @Mock private AgentDownloadTokenService downloadTokens;
    @Mock private CommandLifecycleListener lifecycleListener;
    @Mock private org.springframework.transaction.PlatformTransactionManager transactionManager;

    @org.junit.jupiter.api.BeforeEach void deliveryChecks() {
        org.mockito.Mockito.lenient().when(lifecycleListener.prepareDelivery(org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any(Command.class)))
                .thenAnswer(call -> call.getArgument(1));
        org.mockito.Mockito.lenient().when(repository.lockForDelivery(anyString(), org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.isNull())).thenReturn(1);
    }

    @Test
    void dispatchPersistsCompleteProtobufForReplay() throws Exception {
        when(sender.send(eq("agent-1"), org.mockito.ArgumentMatchers.any(Command.class))).thenReturn(false);
        CommandService service = new CommandService(repository, sender, downloadTokens,
                new AlinkSecProperties(), List.of(lifecycleListener), transactionManager);

        service.dispatch("agent-1", Command.newBuilder().setCollectNow(CmdCollectNow.getDefaultInstance()), null);

        ArgumentCaptor<String> payload = ArgumentCaptor.forClass(String.class);
        verify(repository).insert(anyString(), eq("agent-1"), eq("collect_now"), payload.capture(), isNull(),
                eq(CommandRepository.PRIORITY_HIGH), isNull(), eq(0), eq(0L));
        String encoded = JsonUtils.read(payload.getValue()).path("command_b64").asText();
        Command saved = Command.parseFrom(Base64.getDecoder().decode(encoded));
        assertEquals(Command.PayloadCase.COLLECT_NOW, saved.getPayloadCase());
        assertTrue(saved.getCmdId().length() > 10);
    }

    @ParameterizedTest
    @CsvSource({"agent-v1.bin, agent-v1.bin", "1.2.3+build-linux-amd64.bin, 1.2.3%2Bbuild-linux-amd64.bin"})
    void deliverPendingRefreshesLegacyHttpUpgradeUrlUsingConfiguredHttpsBase(String key, String encodedKey) throws Exception {
        AlinkSecProperties props = new AlinkSecProperties();
        props.getUpgrade().setDownloadBaseUrl("https://console.example.test:8443");
        Command saved = Command.newBuilder().setAgentUpgrade(CmdAgentUpgrade.newBuilder()
                .setDownloadUrl("http://legacy.example.test:8080/api/upgrade/download?packageKey=" + encodedKey + "&token=expired"))
                .build();
        Map<String, Object> row = Map.of(
                "cmd_id", "cmd-1",
                "payload", JsonUtils.write(Map.of("command_b64",
                        Base64.getEncoder().encodeToString(saved.toByteArray()))));
        when(repository.findPendingByAgent(eq("agent-1"), anyInt(), anyLong())).thenReturn(List.of(row));
        when(downloadTokens.issue("agent-1", "agent-upgrade", key)).thenReturn("fresh-token");
        when(sender.send(eq("agent-1"), org.mockito.ArgumentMatchers.any(Command.class))).thenReturn(true);
        CommandService service = new CommandService(repository, sender, downloadTokens, props,
                List.of(lifecycleListener), transactionManager);

        service.deliverPending("agent-1");

        ArgumentCaptor<Command> sent = ArgumentCaptor.forClass(Command.class);
        verify(sender).send(eq("agent-1"), sent.capture());
        Command replay = sent.getValue();
        assertEquals("https://console.example.test:8443/api/upgrade/download?packageKey=" + encodedKey + "&token=fresh-token",
                replay.getAgentUpgrade().getDownloadUrl());
        assertTrue(replay.getRetryReference().size() > 0);
        Command reference = Command.parseFrom(replay.getRetryReference());
        assertEquals(replay.getCmdId(), reference.getCmdId());
        assertTrue(reference.getRetryReference().isEmpty());
        assertEquals(saved.getAgentUpgrade().getDownloadUrl(), reference.getAgentUpgrade().getDownloadUrl());
        verify(repository).markSent("cmd-1");
    }

    @Test
    void mapsPriorityTiersAndComputesBatchWavesCorrectly() {
        assertEquals(CommandRepository.PRIORITY_CRITICAL, CommandService.priorityOf(
                Command.newBuilder().setProtectAction(CmdProtectAction.getDefaultInstance()).build()));
        assertEquals(CommandRepository.PRIORITY_HIGH, CommandService.priorityOf(
                Command.newBuilder().setPolicySync(CmdPolicySync.getDefaultInstance()).build()));
        assertEquals(CommandRepository.PRIORITY_BULK, CommandService.priorityOf(
                Command.newBuilder().setAgentUpgrade(CmdAgentUpgrade.getDefaultInstance()).build()));

        AlinkSecProperties props = new AlinkSecProperties();
        props.getCommandDispatch().setBatchSize(200);
        props.getCommandDispatch().setBatchIntervalMs(5000L);
        Clock fixed = Clock.fixed(Instant.ofEpochMilli(1_000_000L), ZoneOffset.UTC);
        CommandService service = new CommandService(repository, sender, downloadTokens, props,
                List.of(lifecycleListener), transactionManager, fixed);

        assertNull(service.openBatch(1));
        try (var batch = service.openBatch(450)) {
            assertNotNull(batch);
            assertEquals(3, batch.batchCount());
            var slot0 = batch.nextSlot();
            assertEquals(0, slot0.batchIndex());
            assertEquals(0L, slot0.notBeforeMs());
            for (int i = 1; i < 200; i++) {
                assertEquals(0, batch.nextSlot().batchIndex());
            }
            var slot200 = batch.nextSlot();
            assertEquals(1, slot200.batchIndex());
            assertEquals(1_005_000L, slot200.notBeforeMs());
            for (int i = 201; i < 400; i++) {
                assertEquals(1, batch.nextSlot().batchIndex());
            }
            var slot400 = batch.nextSlot();
            assertEquals(2, slot400.batchIndex());
            assertEquals(1_010_000L, slot400.notBeforeMs());
        }
    }

    @Test
    void terminalAckNotifiesDomainListenerOnlyAfterCommandRowWasUpdated() {
        RptAck ack = RptAck.newBuilder()
                .setCmdId("cmd-1")
                .setStage(RptAck.Stage.DONE)
                .setMessage("ok")
                .build();
        when(repository.onAck("agent-1", ack)).thenReturn(1);
        CommandService service = new CommandService(repository, sender, downloadTokens,
                new AlinkSecProperties(), List.of(lifecycleListener), transactionManager);

        service.onAck("agent-1", ack);

        org.mockito.InOrder order = org.mockito.Mockito.inOrder(repository, lifecycleListener);
        order.verify(repository).onAck("agent-1", ack);
        order.verify(lifecycleListener).onTerminal("agent-1", "cmd-1",
                CommandLifecycleListener.TerminalState.DONE, "ok");
    }
}
