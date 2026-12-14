# Puppet: install the Tripvex agent, manage its config and keep it running.
#
#   class { 'tripvex_agent':
#     server_url => 'https://tripvex.example.com:8443',
#     token      => Sensitive(lookup('tripvex::agent_token')),
#     binary_url => 'https://artifacts.example.com/tripvex/0.4.2/tripvex-agent-x86_64-unknown-linux-musl',
#     sha256     => '<the line for that file in the release SHA256SUMS>',
#   }
#
# Host the binary yourself (an artifact server or a Puppet file mount) and
# pin its checksum: the agent runs as root on every host.
class tripvex_agent (
  String              $server_url,
  Sensitive[String]   $token,
  String              $binary_url,
  String              $sha256,
  String              $action           = 'isolate',
  Integer             $alert_only_days  = 14,
  Boolean             $dry_run          = false,
) {
  file { '/etc/tripvex':
    ensure => directory,
    owner  => 'root',
    group  => 'root',
    mode   => '0700',
  }

  file { '/usr/sbin/tripvex-agent':
    ensure         => file,
    source         => $binary_url,
    checksum       => 'sha256',
    checksum_value => $sha256,
    owner          => 'root',
    group          => 'root',
    mode           => '0755',
    notify         => Service['tripvex-agent'],
  }

  file { '/etc/tripvex/agent.toml':
    ensure    => file,
    owner     => 'root',
    group     => 'root',
    mode      => '0600',
    show_diff => false,   # it holds the token
    content   => Sensitive(@("TOML")),
      # Managed by Puppet (tripvex_agent).
      [server]
      urls = ["${server_url}"]
      token = "${token.unwrap}"

      [response]
      action = "${action}"
      min_severity = "critical"
      alert_only_days = ${alert_only_days}
      dry_run = ${dry_run}
      lock_account = true

      [allow]
      # Puppet's own changes to watched files are reported, never contained.
      # Use "puppet@root" if runs also start from root's cron or login.
      config_management = ["puppet"]
      | TOML
    notify    => Service['tripvex-agent'],
  }

  # The unit from packaging/tripvex-agent.service in the Tripvex repository.
  file { '/etc/systemd/system/tripvex-agent.service':
    ensure => file,
    source => 'puppet:///modules/tripvex_agent/tripvex-agent.service',
    owner  => 'root',
    group  => 'root',
    mode   => '0644',
    notify => Service['tripvex-agent'],
  }

  service { 'tripvex-agent':
    ensure => running,
    enable => true,
  }
}
