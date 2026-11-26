package main

// Backup pairs. A backup is the database copy (NAME) plus, when the data
// directory holds sealed settings, a byte-for-byte copy of vault.json beside
// it (NAME.vault.json), so a restore brings back the webhook URL, signing
// secret and pairing keys too. The master key is never copied: without it
// the vault copy is unreadable, which is the point.
//
// Both files are written under a ".partial" name and get their final names
// only after their checks pass: the database copy store.RestoreCheck, the
// vault copy a byte comparison with what was read, the file format and,
// when the master key is at hand, a full unseal. The vault file is renamed
// first, so a backup name never stands for a pair that lacks its settings
// copy. Neither final name is ever overwritten.
//
// Not guaranteed: the two copies are taken one after the other, not as one
// snapshot; a settings change saved between them lands in only one of them.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/UnixDaemon12/security-goblin/internal/store"
	"github.com/UnixDaemon12/security-goblin/internal/vault"
	"github.com/UnixDaemon12/security-goblin/internal/web"
)

// vaultCopyMax bounds the vault file a backup or restore reads (the vault
// package's own limit is 1 MiB).
const vaultCopyMax = 1 << 20

// How the vault copy was checked, for messages.
const (
	vaultUnsealed = "unsealed" // format, bytes and a full unseal with the master key
	vaultCopied   = "copied"   // format and bytes only: no master key here
	vaultNone     = "none"     // the data directory (or the backup) has no vault file
	vaultPresent  = "present"  // restore-check: a copy is beside the backup, format checked
)

var errVaultCopy = fmt.Errorf("%w: the sealed settings copy failed its checks", store.ErrCorrupt)

// pairResult describes a finished backup pair.
type pairResult struct {
	DB         string
	Vault      string // "" when there was no vault file
	VaultCheck string // vaultUnsealed, vaultCopied or vaultNone
	Info       store.BackupInfo
}

// snapshotFunc writes a checked database copy to dest, which must not exist,
// and removes its partial copy on failure.
type snapshotFunc func(ctx context.Context, dest string) (store.BackupInfo, error)

// writeBackupPair writes the backup pair for dataDir at dest (absolute,
// clean, not existing, and neither may dest's vault copy or either partial
// name). key may be nil (CLI without the master key): the vault copy is
// then checked by format and bytes only.
func writeBackupPair(ctx context.Context, dataDir, dest string, key *vault.Key, snap snapshotFunc) (res pairResult, err error) {
	if dest == "" || strings.IndexByte(dest, 0) >= 0 || !filepath.IsAbs(dest) || filepath.Clean(dest) != dest {
		return res, fmt.Errorf("%w: backup path must be absolute and clean", store.ErrInvalid)
	}
	vdest := dest + web.BackupVaultSuffix
	dpart, vpart := dest+web.BackupPartialSuffix, vdest+web.BackupPartialSuffix
	for _, p := range []string{dest, vdest, dpart, vpart} {
		if _, err := os.Lstat(p); err == nil {
			return res, fmt.Errorf("%w: %s already exists; a backup never overwrites anything", fs.ErrExist, p)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return res, fmt.Errorf("%w: %s is not accessible", store.ErrUnsafePath, p)
		}
	}
	var made []string // files this call created, removed again on failure
	defer func() {
		if err != nil {
			for _, p := range made {
				_ = removeOwnRegular(p)
			}
		}
	}()
	info, err := snap(ctx, dpart)
	if err != nil {
		return res, err
	}
	made = append(made, dpart)
	raw, present, err := readVaultFile(vault.Path(dataDir))
	if err != nil {
		return res, err
	}
	res.VaultCheck = vaultNone
	if present {
		if err := writeNew(vpart, raw); err != nil {
			return res, err
		}
		made = append(made, vpart)
		if res.VaultCheck, err = checkVaultCopy(vpart, raw, key); err != nil {
			return res, err
		}
		if err := linkNoClobber(vpart, vdest); err != nil {
			return res, err
		}
		made = append(made, vdest)
		res.Vault = vdest
	}
	if err := linkNoClobber(dpart, dest); err != nil {
		return res, err
	}
	made = append(made, dest)
	if err := syncDirOf(dest); err != nil {
		return res, fmt.Errorf("sync backup directory: %w", err)
	}
	res.DB, res.Info = dest, info
	return res, nil
}

// readVaultFile reads the vault file at path: a missing file is (nil,
// false, nil); anything but a regular file of at most vaultCopyMax bytes is
// refused.
func readVaultFile(path string) ([]byte, bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, vaultFileError("inspect", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: the vault file is not a regular file", store.ErrUnsafePath)
	}
	b, err := readBounded(path)
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, vaultFileError("open", path, err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > vaultCopyMax {
		return nil, fmt.Errorf("%w: %s is not a regular file of at most 1 MiB", store.ErrUnsafePath, path)
	}
	b, err := io.ReadAll(io.LimitReader(f, vaultCopyMax+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	if len(b) > vaultCopyMax {
		return nil, fmt.Errorf("%w: %s is larger than 1 MiB", store.ErrUnsafePath, path)
	}
	return b, nil
}

// vaultFileError classifies an open, create or inspect failure of a vault
// copy, keeping the underlying error: a full disk or quota (ENOSPC,
// EDQUOT) wraps store.ErrFull; a path that is not safe to use (an existing
// file, a link, a non-directory on the way, no permission) wraps
// store.ErrUnsafePath; anything else (a missing directory, an I/O error,
// too many open files) stays as it is and is classified "other".
func vaultFileError(op, path string, err error) error {
	switch {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return fmt.Errorf("%w: cannot %s %s: %w", store.ErrFull, op, path, err)
	case errors.Is(err, syscall.EEXIST), errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR),
		errors.Is(err, syscall.EISDIR), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM),
		errors.Is(err, syscall.ENXIO), errors.Is(err, syscall.EMLINK):
		return fmt.Errorf("%w: cannot %s %s: %w", store.ErrUnsafePath, op, path, err)
	}
	return fmt.Errorf("cannot %s %s: %w", op, path, err)
}

// writeNew creates path (it must not exist) with mode 0600, writes data and
// syncs it.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return vaultFileError("create", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("cannot set the mode of %s: %w", path, err)
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("cannot write %s: %w", path, werr)
	}
	return nil
}

// checkVaultCopy checks the vault copy at path: same bytes as want, the
// vault file format, and with key a full unseal. It reports how it checked.
func checkVaultCopy(path string, want []byte, key *vault.Key) (string, error) {
	got, err := readBounded(path)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(got, want) || vault.CheckFormat(got) != nil {
		return "", errVaultCopy
	}
	if key == nil {
		return vaultCopied, nil
	}
	if _, err := vault.Open(path, *key); err != nil {
		if errors.Is(err, vault.ErrOtherKey) {
			return "", fmt.Errorf("%w: it was sealed with another master key", errVaultCopy)
		}
		return "", errVaultCopy
	}
	return vaultUnsealed, nil
}

// linkNoClobber gives old the name new without ever replacing an existing
// new: a hard link (which fails when new exists), then old is removed. On a
// file system without hard links it checks new is absent and renames.
func linkNoClobber(old, new string) error {
	err := os.Link(old, new)
	switch {
	case err == nil:
		if err := os.Remove(old); err != nil {
			return fmt.Errorf("cannot remove %s: %w", old, err)
		}
		return nil
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("%w: %s already exists; a backup never overwrites anything", fs.ErrExist, new)
	}
	if _, lerr := os.Lstat(new); !errors.Is(lerr, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s already exists; a backup never overwrites anything", fs.ErrExist, new)
	}
	if err := os.Rename(old, new); err != nil {
		return fmt.Errorf("cannot rename %s: %w", old, err)
	}
	return nil
}

// removeOwnRegular removes path when it is a regular file.
func removeOwnRegular(path string) error {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return err
	}
	return os.Remove(path)
}

func syncDirOf(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// optionalKey loads the master key for checking a vault copy, never
// creating one. It returns nil, nil when no key is configured in this
// environment (neither AEGIS_MASTER_KEY_FILE nor the systemd credential is
// set; the CLI often runs outside the service's environment). A key that is
// set but cannot be used (path refused, unreadable, wrong mode or owner,
// malformed) is an error: the command must not quietly skip the unseal
// check the operator asked for by setting it.
func optionalKey(e env, dataDir string) (*vault.Key, error) {
	path, _, err := vault.KeyPath(e.get, dataDir)
	if errors.Is(err, vault.ErrNoKeySet) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	k, _, err := vault.LoadKey(path, false)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	return &k, nil
}

// restoreVault writes raw, the vault copy read from beside the backup at
// the restore's check (present false when there was none), into target as
// vault.json with the checks of a backup: format, the bytes read back and,
// with key, a full unseal. It reports vaultNone when there was no copy.
func restoreVault(raw []byte, present bool, target string, key *vault.Key) (string, error) {
	if !present {
		return vaultNone, nil
	}
	if vault.CheckFormat(raw) != nil {
		return "", errVaultCopy
	}
	dst := vault.Path(target)
	if err := writeNew(dst, raw); err != nil {
		return "", err
	}
	how, err := checkVaultCopy(dst, raw, key)
	if err != nil {
		_ = os.Remove(dst)
		return "", err
	}
	if err := syncDirOf(dst); err != nil {
		_ = os.Remove(dst)
		return "", fmt.Errorf("sync %s: %w", target, err)
	}
	return how, nil
}

// vaultLine is the "vault:" line the backup, restore-check and restore
// commands print.
func vaultLine(path, how string) string {
	switch how {
	case vaultUnsealed:
		return "vault: " + path + " (sealed settings; checked and unsealed with the master key)"
	case vaultCopied:
		return "vault: " + path + " (sealed settings; format and bytes checked, not unsealed: no master key in this environment)"
	case vaultPresent:
		return "vault: " + path + " (sealed settings copy beside the backup; format checked)"
	}
	return "vault: none (no sealed settings: no webhook URL, signing secret or pairing keys)"
}
