use std::time::Duration;

use super::client::{validate_service_names, Output, Podman};
use super::error::{
    contains_ci, Error, Result, PROJECT_NAME, TIMEOUT_ACTION, TIMEOUT_COMPOSE, TIMEOUT_PS,
    TIMEOUT_STOP,
};
use super::status::{
    parse_ps_json, parse_stats_json, parse_version, ContainerState, ContainerStats,
    ContainerStatus,
};

impl Podman {
    pub fn version(&self) -> Result<String> {
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "--version".into(),
        ];
        let out = self.run(&argv, None, TIMEOUT_PS)?;
        Ok(parse_version(&out.stdout).unwrap_or_else(|| out.stdout.trim().to_owned()))
    }
    pub fn is_available(&self) -> bool {
        self.version().is_ok()
    }

    fn info_field(&self, template: &str) -> Result<String> {
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "info".into(),
            "--format".into(),
            template.into(),
        ];
        Ok(self.run(&argv, None, TIMEOUT_PS)?.stdout.trim().to_owned())
    }
    pub fn info_version(&self) -> Result<String> {
        self.info_field("{{.Version.Version}}")
    }
    /// Unparseable is Parse, not false.
    pub fn is_rootless(&self) -> Result<bool> {
        match self.info_field("{{.Host.Security.Rootless}}")?.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(Error::Parse(format!("rootless: {other:?}"))),
        }
    }
    pub fn compose_version(&self) -> Result<String> {
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "compose".into(),
            "version".into(),
        ];
        let out = self.run(&argv, None, TIMEOUT_PS)?;
        Ok(out.stdout.lines().next().unwrap_or("").trim().to_owned())
    }

    /// `podman system migrate` — pause-process recovery ONLY. Stops ALL
    /// rootless containers, restarts nothing (see [`super::PAUSE_PROCESS_RECOVERY`]).
    /// Requires explicit confirmation + re-probe of the failure class; never
    /// automatic, on a timer, or as a generic "podman is broken" hammer.
    pub fn system_migrate(&self) -> Result<Output> {
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "system".into(),
            "migrate".into(),
        ];
        self.run(&argv, None, TIMEOUT_STOP)
    }

    /// Managed = project label matches (either spelling) + service label.
    /// Checked client-side on parsed `ps`, not just server `--filter`, so a
    /// foreign same-named container never passes by name.
    fn is_managed(&self, c: &ContainerStatus) -> bool {
        let project_ok = ["io.podman.compose.project", "com.docker.compose.project"]
            .iter()
            .any(|k| c.labels.get(*k).map(String::as_str) == Some(self.project.as_str()));
        if !project_ok || !c.service.as_deref().is_some_and(|s| !s.is_empty()) {
            return false;
        }
        // Different install-id = another install/foreign squatter, never ours.
        // Absent tolerated only for the default project's pre-label containers.
        match (&self.install_id, c.labels.get("nyams.install-id")) {
            (Some(expected), Some(actual)) => actual == expected,
            (Some(_), None) => self.project == PROJECT_NAME,
            (None, _) => true,
        }
    }

    /// Pre-suffix containers: project `nyams` carrying *our* install-id.
    /// Non-default installs only.
    pub fn legacy_project_containers(&self) -> Result<Vec<ContainerStatus>> {
        if self.project == PROJECT_NAME {
            return Ok(Vec::new());
        }
        let Some(expected) = &self.install_id else {
            return Ok(Vec::new());
        };
        let out = self.run(&self.ps_argv_for(PROJECT_NAME, None), None, TIMEOUT_PS)?;
        Ok(parse_ps_json(&out.stdout)?
            .into_iter()
            .filter(|c| {
                c.labels.get("nyams.install-id") == Some(expected)
                    && c.service.as_deref().is_some_and(|s| !s.is_empty())
                    && ["io.podman.compose.project", "com.docker.compose.project"]
                        .iter()
                        .any(|k| c.labels.get(*k).map(String::as_str) == Some(PROJECT_NAME))
            })
            .collect())
    }

    /// Remove legacy containers by verified ID; returns service names.
    /// Without our install-id they are never touched.
    pub fn remove_legacy_project_containers(&self) -> Result<Vec<String>> {
        let mut removed = Vec::new();
        for c in self.legacy_project_containers()? {
            // Never the synthetic "unknown" name: it could match a foreign container.
            let target = if !c.id.is_empty() {
                c.id.clone()
            } else if let Some(name) = c.names.first() {
                name.clone()
            } else {
                return Err(Error::Unmanaged {
                    container: c.service_or_name().to_owned(),
                    reason: "legacy container has neither id nor name in ps output",
                });
            };
            let argv = vec![
                self.binary.to_string_lossy().into_owned(),
                "rm".into(),
                "--force".into(),
                "--".into(),
                target,
            ];
            self.run(&argv, None, Duration::from_secs(60))?;
            removed.push(c.service_or_name().to_owned());
        }
        Ok(removed)
    }

    /// Resolve name/service to the one managed container (labels verified).
    /// Exact name/id wins, else unique service match. `Ok(None)` = absent or
    /// foreign (indistinguishable, deliberately); ambiguity errors, no guessing.
    fn resolve_managed(&self, container: &str) -> Result<Option<ContainerStatus>> {
        validate_service_names(&[container])?;
        let managed: Vec<ContainerStatus> = self
            .list_containers()?
            .into_iter()
            .filter(|c| self.is_managed(c))
            .collect();
        let exact: Vec<&ContainerStatus> = managed
            .iter()
            .filter(|c| c.id == container || c.names.iter().any(|n| n == container))
            .collect();
        let matches: Vec<&ContainerStatus> = if exact.is_empty() {
            managed
                .iter()
                .filter(|c| c.service.as_deref() == Some(container))
                .collect()
        } else {
            exact
        };
        match matches.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some((*one).clone())),
            _ => Err(Error::Unmanaged {
                container: container.to_owned(),
                reason: "multiple managed containers match that name/service",
            }),
        }
    }

    /// As [`Podman::resolve_managed`], absent/foreign refused. Returns the
    /// verified ID, so a swapped-in container cannot be acted on.
    fn verify_managed(&self, container: &str) -> Result<String> {
        match self.resolve_managed(container)? {
            Some(c) if !c.id.is_empty() => Ok(c.id),
            // Real name only, never synthetic "unknown" (could hit a foreign container).
            Some(c) => c.names.into_iter().next().ok_or_else(|| Error::Unmanaged {
                container: container.to_owned(),
                reason: "managed container has neither id nor name in ps output",
            }),
            None => Err(Error::Unmanaged {
                container: container.to_owned(),
                reason: "no container with that name/service carries the nyams compose labels",
            }),
        }
    }

    /// NetworkMode lowercased; `Ok(None)` = absent/foreign/empty (caller falls
    /// back to bridge). Other failures are Err, not hidden as None.
    pub fn network_mode(&self, container: &str) -> Result<Option<String>> {
        let Some(target) = self.resolve_managed(container)? else {
            return Ok(None);
        };
        let target = if !target.id.is_empty() {
            target.id
        } else if let Some(name) = target.names.into_iter().next() {
            name
        } else {
            return Ok(None);
        };
        let argv = vec![
            self.binary.to_string_lossy().into_owned(),
            "inspect".into(),
            "--format".into(),
            "{{.HostConfig.NetworkMode}}".into(),
            "--".into(),
            target,
        ];
        match self.run(&argv, None, Duration::from_secs(5)) {
            Ok(out) => {
                let mode = out.stdout.trim().to_ascii_lowercase();
                Ok((!mode.is_empty()).then_some(mode))
            }
            Err(e @ Error::Exit { .. }) if contains_ci(e.detail(), "no such") => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub fn is_host_network(&self, container: &str) -> Result<bool> {
        Ok(self.network_mode(container)?.as_deref() == Some("host"))
    }

    /// State from labelled `ps` JSON — not a `name=^x$` regex filter, where
    /// a `.` in a valid name matched any character.
    pub fn container_state(&self, container: &str) -> Result<Option<ContainerState>> {
        Ok(self.resolve_managed(container)?.map(|c| c.state))
    }

    /// Exec only into a label-verified container; inner argv is fixed
    /// caller-built commands, never user input.
    pub fn exec(&self, container: &str, argv: &[&str], timeout: Duration) -> Result<Output> {
        validate_service_names(&[container])?;
        if argv.is_empty() {
            return Err(Error::InvalidNames(vec!["<empty exec argv>".into()]));
        }
        let target = self.verify_managed(container)?;
        let mut full = vec![
            self.binary.to_string_lossy().into_owned(),
            "exec".into(),
            target,
        ];
        full.extend(argv.iter().map(|a| (*a).to_owned()));
        self.run(&full, None, timeout)
    }

    /// Label-verified client-side: a loose server filter cannot list foreign
    /// containers as ours.
    pub fn list_containers(&self) -> Result<Vec<ContainerStatus>> {
        let out = self.run(&self.ps_argv(None), None, TIMEOUT_PS)?;
        Ok(parse_ps_json(&out.stdout)?
            .into_iter()
            .filter(|c| self.is_managed(c))
            .collect())
    }

    /// Verified against the compose service label; disagreement = never acted on.
    pub fn managed_containers(&self, service: &str) -> Result<Vec<ContainerStatus>> {
        validate_service_names(&[service])?;
        let out = self.run(&self.ps_argv(Some(service)), None, TIMEOUT_PS)?;
        Ok(parse_ps_json(&out.stdout)?
            .into_iter()
            .filter(|c| self.is_managed(c) && c.service.as_deref() == Some(service))
            .collect())
    }

    pub fn stats(&self) -> Result<Vec<ContainerStats>> {
        let argv: Vec<String> = [
            self.binary.to_string_lossy().into_owned(),
            "stats".into(),
            "--no-stream".into(),
            "--format".into(),
            "json".into(),
        ]
        .into();
        let out = self.run(&argv, None, Duration::from_secs(15))?;
        parse_stats_json(&out.stdout)
    }

    pub fn containers_exist(&self) -> Result<bool> {
        self.require_compose()?;
        let argv = self.compose_command(&["ps", "--quiet"]);
        let out = self.run(&argv, Some(&self.install_dir), TIMEOUT_PS)?;
        Ok(!out.stdout.trim().is_empty())
    }

    // Empty `services` = whole project.

    fn compose_action(
        &self,
        args: &[&str],
        services: &[&str],
        timeout: Duration,
    ) -> Result<Output> {
        self.require_compose()?;
        validate_service_names(services)?;
        let mut tail: Vec<&str> = args.to_vec();
        tail.extend_from_slice(services);
        let argv = self.compose_command(&tail);
        self.run(&argv, Some(&self.install_dir), timeout)
    }

    /// `--remove-orphans` only on a full start.
    pub fn up(&self, services: &[&str]) -> Result<Output> {
        let mut args = vec!["up", "-d"];
        if services.is_empty() {
            args.push("--remove-orphans");
        }
        self.compose_action(&args, services, TIMEOUT_COMPOSE)
    }
    pub fn stop(&self, services: &[&str]) -> Result<Output> {
        self.compose_action(&["stop"], services, TIMEOUT_STOP)
    }
    pub fn restart(&self, services: &[&str]) -> Result<Output> {
        self.compose_action(&["restart"], services, TIMEOUT_COMPOSE)
    }
    /// Force-recreate so regenerated compose (env/ports/topology/image)
    /// applies; plain `compose restart` reuses containers and ignores changes.
    pub fn up_force_recreate(&self, services: &[&str]) -> Result<Output> {
        let mut args = vec!["up", "-d", "--force-recreate"];
        if services.is_empty() {
            args.push("--remove-orphans");
        }
        self.compose_action(&args, services, TIMEOUT_COMPOSE)
    }
    pub fn pull(&self, services: &[&str]) -> Result<Output> {
        self.compose_action(&["pull"], services, TIMEOUT_COMPOSE)
    }
    pub fn down(&self, volumes: bool) -> Result<Output> {
        let mut args = vec!["down"];
        if volumes {
            args.push("--volumes");
        }
        args.push("--remove-orphans");
        self.compose_action(&args, &[], TIMEOUT_STOP)
    }
    pub fn compose_rm(&self, services: &[&str]) -> Result<Output> {
        self.compose_action(&["rm", "-f"], services, TIMEOUT_STOP)
    }
    pub fn compose_remove_service(&self, service: &str) -> Result<Output> {
        self.compose_action(&["rm", "--stop", "--force"], &[service], Duration::from_secs(120))
    }

    pub fn logs(&self, service: &str, tail: u32) -> Result<Output> {
        self.require_compose()?;
        validate_service_names(&[service])?;
        let tail_arg = format!("--tail={tail}");
        let argv = self.compose_command(&["logs", "--no-color", &tail_arg, service]);
        self.run(&argv, Some(&self.install_dir), TIMEOUT_ACTION)
    }

    pub fn logs_follow(&self, service: &str) -> Result<Output> {
        self.require_compose()?;
        validate_service_names(&[service])?;
        let argv = self.compose_command(&["logs", "-f", service]);
        self.run_inherit(&argv, Some(&self.install_dir))
    }


    /// Direct verb on a label-verified container, addressed by verified ID:
    /// a foreign container sharing a service's name is refused, never touched.
    fn direct(&self, verb: &str, container: &str, extra: &[&str], timeout: Duration) -> Result<Output> {
        let target = self.verify_managed(container)?;
        let mut argv = vec![
            self.binary.to_string_lossy().into_owned(),
            verb.to_owned(),
        ];
        argv.extend(extra.iter().map(|a| (*a).to_owned()));
        argv.push("--".into());
        argv.push(target);
        // No cwd: direct verbs must work if the install dir is already gone.
        self.run(&argv, None, timeout)
    }
    pub fn pause(&self, container: &str) -> Result<Output> {
        self.direct("pause", container, &[], Duration::from_secs(60))
    }
    pub fn unpause(&self, container: &str) -> Result<Output> {
        self.direct("unpause", container, &[], Duration::from_secs(60))
    }
    pub fn rm_force(&self, container: &str) -> Result<Output> {
        self.direct("rm", container, &["--force"], Duration::from_secs(60))
    }
}

#[cfg(test)]
mod tests;
