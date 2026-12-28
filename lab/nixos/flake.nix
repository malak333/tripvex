# The base disk of the lab's NixOS host. Build it from the copy that
# `labctl nixos-src <dir>` makes, which adds vmkey.pub and segment.json:
#
#   nix build path:.#image -L        ->  result/nixos2611.vhdx
{
  description = "Tripvex lab: NixOS target for Hyper-V Generation 1";

  # A commit of nixos-26.11, not the branch: the same disk every time.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/6aa7b2cef3e53e8098d6f01a7dc8f54b350f4957";

  outputs = { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      nixos = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [ ./configuration.nix ];
      };
    in
    {
      nixosConfigurations.nixos = nixos;

      # NixOS's own Hyper-V image is for Generation 2 (EFI). The lab's VMs are
      # Generation 1, so this is a BIOS disk with an MBR.
      packages.${system}.image = import (nixpkgs + "/nixos/lib/make-disk-image.nix") {
        inherit (nixos) config pkgs;
        inherit (nixpkgs) lib;
        name = "tvx-nixos-image";
        baseName = "nixos2611";
        partitionTableType = "legacy";
        diskSize = 20 * 1024; # MiB, as the other base disks
        copyChannel = false;
        format = "raw"; # the builder makes no VHDX; the same conversion as hyperv-image.nix
        postVM = ''
          ${nixos.pkgs.vmTools.qemu}/bin/qemu-img convert -f raw -o subformat=dynamic -O vhdx $diskImage $out/nixos2611.vhdx
          rm $diskImage
        '';
      };
    };
}
