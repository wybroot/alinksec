package com.alinksec.service.command;

import com.alinksec.proto.Command;

/** Receives command state changes that drive durable domain state. */
public interface CommandLifecycleListener {

    enum TerminalState {
        DONE,
        FAILED,
        TIMEOUT
    }

    /** Raised by prepareDelivery when domain state proves the command already reached a durable outcome. */
    final class CommandAlreadySatisfiedException extends RuntimeException {
        private final boolean succeeded;

        public CommandAlreadySatisfiedException(boolean succeeded, String message) {
            super(message);
            this.succeeded = succeeded;
        }

        public boolean succeeded() {
            return succeeded;
        }
    }

    default void onDispatched(String agentId, Command command) {
    }

    default void onTerminal(String agentId, String cmdId, TerminalState state, String message) {
    }

    default Command prepareDelivery(String agentId,Command command) { return command; }

    default void beforeAck(String agentId,String cmdId) { }
}
