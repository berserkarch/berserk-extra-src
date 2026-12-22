![Berserk Extra SRC](https://placehold.co/800x200/282a36/f8f8f2?text=Berserk+Extra+SRC)

## Installation

Get keys on the system

```bash
sudo pacman-key --init
sudo pacman-key --populate
sudo pacman-key --recv-keys E5B40954BD3C98D9BB0F70C805DB3DDFA247469A
sudo pacman-key --lsign-key E5B40954BD3C98D9BB0F70C805DB3DDFA247469A
sudo pacman -Syy --noconfirm
```

Create a one-line mirrorlist to start with (the `berserk-mirrorlist` package brings the full list, below):

```bash
echo 'Server = https://packages.berserkarch.org/$repo/$arch' | sudo tee /etc/pacman.d/berserk-mirrorlist
```

Then add the following code snippet to your `/etc/pacman.conf`:

```bash
# Entry in file /etc/pacman.conf:
[berserkarch-core]
SigLevel = Required DatabaseOptional
Include = /etc/pacman.d/berserk-mirrorlist

[berserkarch-aur]
SigLevel = Required DatabaseOptional
Include = /etc/pacman.d/berserk-mirrorlist

[berserkarch-extra]
SigLevel = Required DatabaseOptional
Include = /etc/pacman.d/berserk-mirrorlist
```

On Berserk Arch itself this is already set up, in `/etc/pacman.d/berserkarch.conf`.

Then update and install the mirrorlist package. pacman keeps your one-line file and saves the full list as a `.pacnew`, so move that into place; from then on, updates to the list arrive with `pacman -Syu`:

```bash
sudo pacman -Syu
sudo pacman -S --overwrite /etc/pacman.d/berserk-mirrorlist berserk-mirrorlist
sudo mv /etc/pacman.d/berserk-mirrorlist.pacnew /etc/pacman.d/berserk-mirrorlist
```

Mirrors, in order: `packages.berserkarch.org` (Cloudflare R2), then GitLab and GitHub.
