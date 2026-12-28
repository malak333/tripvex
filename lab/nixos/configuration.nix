# The lab's NixOS host. What provision/common.sh and the scenarios write into
# /etc on other hosts is declared here: on NixOS those files are read-only.
{ lib, pkgs, ... }:
let
  # Written by `labctl nixos-src` from lab/config: name, address, gateway, dns.
  segment = builtins.fromJSON (builtins.readFile ./segment.json);
in
{
  # ---- boot: Hyper-V Generation 1 ------------------------------------------
  fileSystems."/" = {
    device = "/dev/disk/by-label/nixos";
    fsType = "ext4";
    autoResize = true;
  };
  boot.growPartition = true;
  boot.loader.timeout = 1;
  boot.loader.grub = {
    enable = true;
    device = "/dev/sda"; # its name on Hyper-V; the image builder maps it to its own disk
    # GRUB on the serial console, for `hv.ps1 log`.
    font = null;
    splashImage = null;
    extraConfig = ''
      serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1
      terminal_input --append serial
      terminal_output --append serial
    '';
  };
  boot.kernelParams = [ "console=tty0" "console=ttyS0,115200" ];
  virtualisation.hypervGuest.enable = true;

  # ---- network: one static address, no DHCP on the segment ------------------
  networking = {
    hostName = segment.name;
    usePredictableInterfaceNames = false;
    useDHCP = false;
    interfaces.eth0.ipv4.addresses = [ { inherit (segment) address; prefixLength = 24; } ];
    defaultGateway = segment.gateway;
    nameservers = [ segment.dns ];
    nftables.enable = true; # also puts nft on the PATH, which the agent isolates with
    firewall.enable = true; # (port 22 is opened by services.openssh)
  };

  # ---- ssh: what pw_login_setup (lib.sh) changes elsewhere ------------------
  services.openssh = {
    enable = true;
    settings = {
      UseDns = false;
      PasswordAuthentication = true;
      KbdInteractiveAuthentication = false;
      PerSourcePenalties = "no";
    };
  };

  # Records its bans in the journal only (logtarget SYSLOG, no log file), which
  # is the case scenario 20 wants. As in provision/target.sh: no blocking, and
  # no bans but those it is told to make.
  services.fail2ban = {
    enable = true;
    jails.sshd.settings = {
      action = "";
      maxretry = 1000;
      bantime = "1h";
    };
  };

  # ---- accounts --------------------------------------------------------------
  users.users.lab = {
    isNormalUser = true;
    extraGroups = [ "wheel" ];
    openssh.authorizedKeys.keyFiles = [ ./vmkey.pub ];
  };
  security.sudo.wheelNeedsPassword = false;
  # The foothold and its over-broad sudo rule; target.sh adds the attacker's key.
  users.groups.appsvc = { };
  users.users.appsvc = {
    isNormalUser = true;
    group = "appsvc";
  };
  security.sudo.extraRules = lib.mkAfter [
    {
      users = [ "appsvc" ];
      commands = [ { command = "/usr/bin/env"; options = [ "NOPASSWD" ]; } ];
    }
  ];

  # ---- audit -----------------------------------------------------------------
  security.audit.enable = true; # never "lock": the agent could not add its rules
  security.auditd.enable = true;

  # ---- what the scenarios expect to find ---------------------------------------
  environment.systemPackages = with pkgs; [ curl iproute2 nftables procps shadow ];
  systemd.tmpfiles.rules = [
    "d /opt/tvx 0755 root root -"
    "d /etc/tvx 0755 root root -"
    "d /etc/sudoers.d 0750 root root -" # read by nothing here; scenario 08 writes to it
    # `useradd -s /bin/bash`: NixOS itself has only /bin/sh.
    "L+ /bin/bash - - - - ${pkgs.bashInteractive}/bin/bash"
  ];

  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  documentation.enable = false;
  system.stateVersion = "26.11";
}
