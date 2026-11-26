package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// The result of the last "aegis backup" command is kept in the data
// directory as a small JSON file, so the server's status (which tracks its
// own backups in memory) does not read "never backed up" after a backup
// made with the command. The command may run while the server holds the
// database, so this is a file beside it, not a database row. It holds a
// time, ok, a fixed-vocabulary failure class and the source; never a path
// or error text.

// BackupRecordName is the record file's name in the data directory.
const BackupRecordName = "last-backup.json"

// maxBackupRecord bounds the record file read.
const maxBackupRecord = 1 << 10

// BackupSourceCLI marks a record written by the aegis backup command.
const BackupSourceCLI = "cli"

// BackupRecord is one backup's outcome.
type BackupRecord struct {
	At     time.Time `json:"at"`
	OK     bool      `json:"ok"`
	Class  string    `json:"class,omitempty"` // failure class, "" when ok
	Source string    `json:"source"`
}

type backupRecordFile struct {
	V int `json:"v"`
	BackupRecord
}

// WriteBackupRecord replaces dir's record file with r: an exclusive temp
// file (0600) in dir, fsync, rename, directory fsync. dir must pass the data
// directory policy and hold the database file.
func WriteBackupRecord(dir string, r BackupRecord) (err error) {
	if err := checkDir(dir); err != nil {
		return err
	}
	if _, err := checkFile(filepath.Join(dir, DBFileName), true); err != nil {
		return err
	}
	if r.At.IsZero() || r.Source == "" || len(r.Class) > 64 || len(r.Source) > 16 {
		return fmt.Errorf("%w: backup record", ErrInvalid)
	}
	r.At = r.At.UTC().Truncate(time.Second)
	b, err := json.Marshal(backupRecordFile{V: 1, BackupRecord: r})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-backup-record-*")
	if err != nil {
		return fmt.Errorf("%w: cannot create the backup record", ErrUnsafePath)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(append(b, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(dir, BackupRecordName)); err != nil {
		return err
	}
	return syncDir(dir)
}

// ReadBackupRecord reads dir's record file. found is false when there is
// none. A record that is not a small regular file owned by this user with no
// group or other bits, or does not parse, is an error (and is not shown).
func ReadBackupRecord(dir string) (r BackupRecord, found bool, err error) {
	if dir == "" {
		return r, false, nil
	}
	f, err := os.OpenFile(filepath.Join(dir, BackupRecordName), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return r, false, nil
	}
	if err != nil {
		return r, false, fmt.Errorf("%w: backup record not accessible", ErrUnsafePath)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ownedByMe(fi) || fi.Size() > maxBackupRecord {
		return r, false, fmt.Errorf("%w: backup record", ErrUnsafePath)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBackupRecord+1))
	if err != nil || len(b) > maxBackupRecord {
		return r, false, fmt.Errorf("%w: backup record", ErrCorrupt)
	}
	var rf backupRecordFile
	if err := json.Unmarshal(b, &rf); err != nil || rf.V != 1 || rf.At.IsZero() || rf.Source == "" {
		return r, false, fmt.Errorf("%w: backup record", ErrCorrupt)
	}
	return rf.BackupRecord, true, nil
}
