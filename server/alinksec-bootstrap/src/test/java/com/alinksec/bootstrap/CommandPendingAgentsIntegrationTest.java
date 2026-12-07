package com.alinksec.bootstrap;

import com.alinksec.service.command.CommandRepository;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class CommandPendingAgentsIntegrationTest {
    @Test void batchLookupExcludesOtherOwnersAndTerminalCommandsAndBoundsParameters() {
        var source=new SingleConnectionDataSource("jdbc:sqlite::memory:",true);
        try {
            var jdbc=new JdbcTemplate(source);
            jdbc.execute("CREATE TABLE t_command(agent_id TEXT,status INTEGER,priority INTEGER NOT NULL DEFAULT 50,not_before_ms INTEGER NOT NULL DEFAULT 0)");
            jdbc.execute("CREATE INDEX idx_cmd_agent_status ON t_command(agent_id,status)");
            jdbc.update("""
                    INSERT INTO t_command(agent_id,status,priority,not_before_ms) VALUES
                    ('local-a',0,50,100),('local-a',0,70,500),('local-b',0,10,100),
                    ('future-wave',0,50,5000),('other-owner',0,10,100),('completed',4,10,100),('sent',1,10,100)
                    """);
            var repository=new CommandRepository(jdbc,new DatabaseDialect(new AlinkSecProperties()));
            assertEquals(List.of("local-a","local-b"),repository.findDuePendingAgents(List.of("local-b","completed","local-a","sent","future-wave"), 1000L));
            assertEquals(List.of("local-b"),repository.findDueCriticalPendingAgents(List.of("local-b","completed","local-a","sent","future-wave"), 1000L));
            assertEquals(List.of("future-wave","local-a","local-b"),repository.findDuePendingAgents(List.of("local-b","local-a","future-wave"), 5000L));
            assertEquals(List.of(),repository.findDuePendingAgents(List.of(), 1000L));
            // Parameters remain values even if an authenticated id is malformed.
            assertEquals(List.of(),repository.findDuePendingAgents(List.of("') OR 1=1 --"), 1000L));
            assertThrows(IllegalArgumentException.class,()->repository.findDuePendingAgents(java.util.Collections.nCopies(257,"local-a"), 1000L));
        } finally { source.destroy(); }
    }
}
