//! Which notifier is told of what.
//!
//! Each notifier has a `min_severity`. Settings by rule and by host narrow or
//! widen that: a guessed password on the phone without every other high
//! alert, the database hosts in a channel of their own. Two things hold
//! whatever these settings say:
//!
//! - That Tripvex cuts a host off, or failed to, is told to every notifier that
//!   covers the host, and to all of them when none does.
//! - An alarm about several hosts goes to whoever covers one of them.

use crate::ai::wants_containment;
use crate::config::NotifierCfg;
use tripvex_common::{Envelope, Finding, Phase, Severity};

/// `*` in a pattern stands for any text. Upper and lower case are the same.
pub fn matches(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.to_lowercase(), text.to_lowercase());
    let mut parts = p.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = t.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

fn any(patterns: &[String], text: &str) -> bool {
    patterns.iter().any(|p| matches(p, text))
}

/// Whether this call says that Tripvex isolates the host or shuts it down. The
/// first two calls only announce it: the AI review or the fleet brake may
/// still hold it.
pub fn cut_off(env: &Envelope) -> bool {
    env.phase == Phase::Action && !env.test && env.action.as_ref().is_some_and(wants_containment)
}

/// Whether this says that a host could not be cut off, which whoever was told
/// that it is has to know. Not that the agent cannot tell, for now, whether
/// the host still is: that is high, and names neither an incident nor what it
/// found.
pub fn not_contained(env: &Envelope) -> bool {
    let failed = |f: &Finding| {
        f.rule == "response.failed"
            && (f.severity == Severity::Critical
                || f.evidence.contains_key("incident")
                || f.evidence.contains_key("found"))
    };
    !env.test && env.findings.iter().any(failed)
}

/// The rule a finding is about: a summary of several hosts is about theirs.
fn about(f: &Finding) -> [&str; 2] {
    let of = match f.rule.as_str() {
        crate::correlate::SUMMARY_RULE => f.evidence.get("rule"),
        _ => None,
    };
    [&f.rule, of.unwrap_or(&f.rule)]
}

/// The rules that found the same start: the agent reports it once.
fn also(f: &Finding) -> impl Iterator<Item = &str> {
    f.evidence
        .get("also")
        .into_iter()
        .flat_map(|a| a.split(", "))
}

impl NotifierCfg {
    pub fn min(&self) -> Severity {
        self.severity.unwrap_or(Severity::Medium)
    }

    /// `hosts`: id and name of each; none when it is about the whole fleet.
    fn covers(&self, hosts: &[(&str, &str)]) -> bool {
        let named = |patterns: &[String], (id, name): (&str, &str)| {
            any(patterns, id) || (!name.is_empty() && any(patterns, name))
        };
        hosts.is_empty()
            || hosts.iter().any(|h| {
                self.only_hosts.as_ref().is_none_or(|p| named(p, *h))
                    && !named(&self.except_hosts, *h)
            })
    }

    /// Whether it is told of findings of this rule and severity.
    fn takes(&self, f: &Finding) -> bool {
        let own = |p: &[String]| about(f).iter().any(|r| any(p, r));
        // (Not if there is more in it.)
        if own(&self.except_rules) && also(f).all(|r| any(&self.except_rules, r)) {
            return false;
        }
        let named = |p: &[String]| own(p) || also(f).any(|r| any(p, r));
        named(&self.also_rules)
            || (f.severity >= self.min() && self.only_rules.as_deref().is_none_or(named))
    }

    fn wants(&self, env: &Envelope, hosts: &[(&str, &str)]) -> bool {
        if !self.enabled || !self.phase_list.contains(&env.phase) || !self.covers(hosts) {
            return false;
        }
        // A false alarm must not take a healthy host off the network without
        // anybody being told.
        if cut_off(env) || not_contained(env) {
            return true;
        }
        let by_rule = self.only_rules.is_some()
            || !(self.also_rules.is_empty() && self.except_rules.is_empty());
        if by_rule && !env.test && !env.findings.is_empty() {
            env.findings.iter().any(|f| self.takes(f))
        } else {
            env.severity >= self.min()
        }
    }

    /// What it is told of, for a person who checks the settings.
    pub fn told_of(&self) -> String {
        if !self.enabled {
            return "nothing (enabled = false)".into();
        }
        let mut s = match self.min() {
            Severity::Critical => "critical alerts".to_string(),
            Severity::Info => "every alert".to_string(),
            sev => format!("alerts of severity {} or higher", sev),
        };
        if let Some(p) = &self.only_rules {
            s.push_str(&format!(" of {}", p.join(", ")));
        }
        if !self.also_rules.is_empty() {
            s.push_str(&format!(
                ", and {} whatever the severity",
                self.also_rules.join(", ")
            ));
        }
        if !self.except_rules.is_empty() {
            s.push_str(&format!(", but not {}", self.except_rules.join(", ")));
        }
        if self.phase_list.contains(&Phase::Action) {
            s.push_str(", and whenever a host is cut off or could not be");
        }
        if let Some(p) = &self.only_hosts {
            s.push_str(&format!("; only for the hosts {}", p.join(", ")));
        }
        if !self.except_hosts.is_empty() {
            s.push_str(&format!(
                "; not for the hosts {}",
                self.except_hosts.join(", ")
            ));
        }
        s
    }

    fn told_of_every_critical_alert(&self) -> bool {
        self.enabled
            && self.phase_list.contains(&Phase::Detected)
            && self.only_rules.is_none()
            && self.except_rules.is_empty()
            && self.only_hosts.is_none()
            && self.except_hosts.is_empty()
    }
}

/// Whom an incident is about.
#[derive(Clone, Copy, Debug)]
pub enum About<'a> {
    /// The host it names.
    Itself,
    /// These hosts (id and name): any of them will do.
    Hosts(&'a [(String, String)]),
    /// No host in particular.
    Everyone,
}

/// The notifiers that are told of this call.
pub fn recipients<'a>(all: &'a [NotifierCfg], env: &Envelope, whom: About) -> Vec<&'a NotifierCfg> {
    let hosts: Vec<(&str, &str)> = match whom {
        // (An alarm of the server's own.)
        About::Itself if env.agent.id == "fleet" => Vec::new(),
        About::Itself => vec![(&env.agent.id, &env.agent.hostname)],
        About::Hosts(h) => h.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect(),
        About::Everyone => Vec::new(),
    };
    let to: Vec<_> = all.iter().filter(|n| n.wants(env, &hosts)).collect();
    if to.is_empty() && (cut_off(env) || not_contained(env)) {
        return all
            .iter()
            .filter(|n| n.enabled && n.phase_list.contains(&env.phase))
            .collect();
    }
    to
}

/// What in these settings may not be what was meant.
pub fn doubts(all: &[NotifierCfg]) -> Vec<String> {
    let mut out = Vec::new();
    if all.iter().any(|n| n.enabled) && !all.iter().any(|n| n.told_of_every_critical_alert()) {
        out.push(
            "no single notifier is told of every critical alert: make sure that together they cover all hosts and rules. What none of them covers is only on the dashboard"
                .to_string(),
        );
    }
    let known = known_rules();
    for n in all {
        let named = [&n.also_rules, &n.except_rules];
        let named = named
            .into_iter()
            .flatten()
            .chain(n.only_rules.iter().flatten());
        for p in named.filter(|p| !known.iter().any(|r| matches(p, r))) {
            out.push(format!(
                "{}: this version has no rule {} (docs/RULES.md lists them)",
                n.name, p
            ));
        }
    }
    out
}

/// Every rule that is documented (and some settings: this is only a hint).
fn known_rules() -> Vec<&'static str> {
    include_str!("../../../docs/RULES.md")
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|s| s.contains('.') && crate::clip::plain_rule(s))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{tests::base, Config};
    use crate::notify::tests::sample;

    #[test]
    fn patterns() {
        for (p, t) in [
            ("auth.login", "auth.login"),
            ("AUTH.*", "auth.login"),
            ("*", ""),
            ("*", "x"),
            ("*.example.com", "db-1.Example.com"),
            ("db-*.example.*", "db-1.example.com"),
            ("a*b*b", "a-b-b"),
            ("**x", "x"),
        ] {
            assert!(matches(p, t), "{} {}", p, t);
        }
        for (p, t) in [
            ("auth.login", "auth.login_from_banned"),
            ("auth.*", "xauth.login"),
            ("a*b*b", "a-b"),
            ("ab*b", "ab"),
            ("", "x"),
        ] {
            assert!(!matches(p, t), "{} {}", p, t);
        }
    }

    fn notifiers(text: &str) -> Vec<NotifierCfg> {
        let c = Config::parse(&format!("{}{}", base(), text));
        c.unwrap().notifiers
    }

    fn hook(name: &str, more: &str) -> String {
        format!(
            "[[notifier]]\ntype = \"ntfy\"\nname = \"{}\"\nurl = \"https://ntfy.example.com/t\"\n{}\n",
            name, more
        )
    }

    fn alert(rule: &str, sev: Severity) -> Envelope {
        let mut e = sample(Phase::Detected);
        e.severity = sev;
        e.findings[0].severity = sev;
        e.findings[0].rule = rule.into();
        e
    }

    fn told(all: &[NotifierCfg], env: &Envelope, hosts: &[(String, String)]) -> String {
        let whom = match hosts {
            [] => About::Itself,
            h => About::Hosts(h),
        };
        let to: Vec<_> = recipients(all, env, whom)
            .into_iter()
            .map(|n| n.name.as_str())
            .collect();
        to.join(" ")
    }

    #[test]
    fn a_guessed_password_reaches_the_phone_without_every_high_alert() {
        let all = notifiers(
            &(hook(
                "phone",
                "min_severity = \"critical\"\nalso_rules = [\"auth.guessed_login\"]",
            ) + &hook("chat", "min_severity = \"critical\"")
                + &hook(
                    "ssh",
                    "only_rules = [\"auth.*\"]\nexcept_rules = [\"auth.login\"]",
                )),
        );
        let to = |rule, sev| told(&all, &alert(rule, sev), &[]);
        assert_eq!(to("auth.guessed_login", Severity::High), "phone ssh");
        assert_eq!(to("fim.sudoers", Severity::High), "");
        assert_eq!(to("fim.sudoers", Severity::Critical), "phone chat");
        assert_eq!(to("auth.bruteforce", Severity::Medium), "ssh");
        assert_eq!(to("auth.login", Severity::High), "");
        // (The default `min_severity` still holds for `only_rules`.)
        assert_eq!(to("auth.unknown_user", Severity::Low), "");
        // One finding among several is enough, but its own severity counts.
        let mut e = alert("fim.sudoers", Severity::Critical);
        e.findings
            .push(alert("auth.bruteforce", Severity::Low).findings.remove(0));
        assert_eq!(told(&all, &e, &[]), "phone chat");
        e.findings
            .push(alert("auth.bruteforce", Severity::High).findings.remove(0));
        assert_eq!(told(&all, &e, &[]), "phone chat ssh");
        // A summary of several hosts goes by the rule it is about.
        let mut e = alert(crate::correlate::SUMMARY_RULE, Severity::High);
        e.findings[0]
            .evidence
            .insert("rule".into(), "auth.x".into());
        assert_eq!(told(&all, &e, &[]), "ssh");
        for (rule, to) in [("auth.guessed_login", "phone ssh"), ("auth.login", "")] {
            e.findings[0].evidence.insert("rule".into(), rule.into());
            assert_eq!(told(&all, &e, &[]), to);
        }
        // A test alert is not held back by its rule.
        let mut e = alert("test.alert", Severity::High);
        e.test = true;
        assert_eq!(told(&all, &e, &[]), "ssh");
    }

    /// One start, one finding: the agent names the other rules in `also`.
    #[test]
    fn a_finding_counts_for_every_rule_in_it() {
        let all = notifiers(
            &(hook("decoys", "only_rules = [\"honeytoken.*\"]")
                + &hook(
                    "phone",
                    "min_severity = \"critical\"\nalso_rules = [\"honeytoken.*\"]",
                )
                + &hook("rest", "except_rules = [\"proc.service_*\"]")),
        );
        let mut e = alert("proc.service_program", Severity::High);
        assert_eq!(told(&all, &e, &[]), "");
        for (also, to) in [
            (
                "proc.campaign_name, honeytoken.touched",
                "decoys phone rest",
            ),
            ("net.drop_site", "rest"),
            ("proc.service_shell", ""),
        ] {
            e.findings[0].evidence.insert("also".into(), also.into());
            assert_eq!(told(&all, &e, &[]), to, "{}", also);
        }
    }

    #[test]
    fn hosts_can_have_a_notifier_of_their_own() {
        let all = notifiers(
            &(hook("db", "only_hosts = [\"db-*\"]")
                + &hook("rest", "except_hosts = [\"db-*\", \"LAB.example.com\"]")),
        );
        let on = |id: &str, name: &str| {
            let mut e = alert("fim.cron", Severity::High);
            e.agent.id = id.into();
            e.agent.hostname = name.into();
            e
        };
        assert_eq!(told(&all, &on("db-1", ""), &[]), "db");
        assert_eq!(told(&all, &on("4f2a", "DB-1.example.com"), &[]), "db");
        assert_eq!(told(&all, &on("web-1", "web-1"), &[]), "rest");
        assert_eq!(told(&all, &on("x", "lab.example.com"), &[]), "");
        // About several hosts, or the fleet.
        let host = |s: &str| (s.to_string(), s.to_string());
        let some = [host("web-1"), host("db-1")];
        assert_eq!(told(&all, &on("web-1", ""), &some), "db rest");
        assert_eq!(told(&all, &on("fleet", "2 hosts"), &some[1..]), "db");
        assert_eq!(told(&all, &on("fleet", "fleet"), &[]), "db rest");
        let of_nobody = recipients(&all, &on("new hosts at 192.0.2.7", ""), About::Everyone);
        assert_eq!(of_nobody.len(), 2);
    }

    #[test]
    fn a_cut_off_is_always_told() {
        let all = notifiers(
            &(hook("db", "only_hosts = [\"db-*\"]\nmin_severity = \"critical\"")
                + &hook("ssh", "only_rules = [\"auth.*\"]\nexcept_hosts = [\"lab\"]")
                + &hook("early", "phases = [\"detected\"]")
                + &hook("off", "enabled = false")),
        );
        let cut = |id: &str| {
            let mut e = sample(Phase::Action);
            e.severity = Severity::Low;
            e.findings[0].severity = Severity::Low;
            e.agent.id = id.into();
            e.agent.hostname = id.into();
            e
        };
        assert_eq!(told(&all, &cut("db-1"), &[]), "db ssh");
        assert_eq!(told(&all, &cut("web-1"), &[]), "ssh");
        // Nobody covers this one.
        assert_eq!(told(&all, &cut("lab"), &[]), "db ssh");
        let mut e = cut("lab");
        e.action.as_mut().unwrap().dry_run = true;
        assert_eq!(told(&all, &e, &[]), "");
        // Whoever was told so is told that it failed.
        for (id, to) in [("db-1", "db ssh"), ("web-1", "ssh"), ("lab", "db ssh")] {
            let mut e = alert("response.failed", Severity::Critical);
            e.agent.id = id.into();
            e.agent.hostname = id.into();
            e.phase = Phase::Action;
            assert_eq!(told(&all, &e, &[]), to, "{}", id);
            e.test = true;
            e.severity = Severity::Low;
            assert_eq!(told(&all, &e, &[]), "", "{}", id);
            // Not known for the moment: like any other high alert.
            let mut e = alert("response.failed", Severity::High);
            e.agent.id = id.into();
            assert_eq!(told(&all, &e, &[]), "early", "{}", id);
            // The host's own settings may rate it lower.
            e.phase = Phase::Action;
            e.findings[0]
                .evidence
                .insert("incident".into(), "0011".into());
            assert_eq!(told(&all, &e, &[]), to, "{}", id);
        }
    }

    #[test]
    fn settings_are_explained() {
        let all = notifiers(
            &(hook(
                "phone",
                "min_severity = \"critical\"\nalso_rules = [\"auth.guessed_login\", \"auth.gessed_login\"]\nonly_hosts = [\"db-*\"]",
            ) + &hook("x", "min_severity = \"high\"\nonly_rules = [\"fim.*\"]\nexcept_rules = [\"fim.cron\"]\nphases = [\"detected\"]\nexcept_hosts = [\"lab\"]")),
        );
        assert_eq!(all[0].told_of(), "critical alerts, and auth.guessed_login, auth.gessed_login whatever the severity, and whenever a host is cut off or could not be; only for the hosts db-*");
        assert_eq!(
            all[1].told_of(),
            "alerts of severity high or higher of fim.*, but not fim.cron; not for the hosts lab"
        );
        let d = doubts(&all);
        assert_eq!(d.len(), 2, "{:?}", d);
        assert!(d[0].contains("no single notifier is told of every critical alert"));
        assert!(d[1].contains("phone: this version has no rule auth.gessed_login"));
        assert!(doubts(&notifiers(&hook("a", "min_severity = \"critical\""))).is_empty());
        assert!(doubts(&[]).is_empty());
        // Those that are raised outside the agent's rule modules.
        for rule in [
            "agent.quiet",
            "agent.offline",
            "agent.armed",
            "agent.disarmed",
            "agent.flooding",
            "response.failed",
            "directory.lockout_failed",
            "crowdsec.ban_failed",
            "fleet.containment_held",
            "correlation.multi_host",
            "honeytoken.used_elsewhere",
            "canary.tripped",
        ] {
            assert!(known_rules().contains(&rule), "{}", rule);
        }
    }

    #[test]
    fn unusable_settings_are_refused() {
        for (more, says) in [
            ("only_rules = []", "only_rules must name at least one"),
            ("only_hosts = []", "only_hosts must name at least one"),
            ("also_rules = [\"\"]", "also_rules"),
            ("except_rules = [\"a b\"]", "except_rules: 'a b'"),
            ("except_hosts = [\" \"]", "except_hosts"),
        ] {
            let e = Config::parse(&format!("{}{}", base(), hook("n", more)));
            let e = e.unwrap_err();
            assert!(e.contains(says), "{}: {}", more, e);
        }
    }
}
