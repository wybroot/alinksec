-- A product version may have a native executable for each supported platform.
ALTER TABLE t_agent_upgrade_package DROP CONSTRAINT t_agent_upgrade_package_version_key;
ALTER TABLE t_agent_upgrade_package ADD CONSTRAINT uq_upgrade_version_platform UNIQUE (version, platform);
