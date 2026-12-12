package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// fileSpec — файл, который нужно записать.
type fileSpec struct {
	path string
	data []byte
	mode os.FileMode
}

// fileBackup — предыдущее содержимое файла для отката.
type fileBackup struct {
	path    string
	data    []byte
	mode    os.FileMode
	existed bool
}

// applyFiles атомарно записывает файлы и возвращает функцию отката. При ошибке
// уже записанные файлы восстанавливаются до возврата.
func applyFiles(specs []fileSpec) (func() error, error) {
	backups := make([]fileBackup, 0, len(specs))
	for i, spec := range specs {
		backup, err := snapshotFile(spec.path)
		if err != nil {
			_ = restoreFiles(backups[:i])
			return nil, err
		}
		backups = append(backups, backup)

		if err := writeFileAtomic(spec.path, spec.data, spec.mode); err != nil {
			_ = restoreFiles(backups[:i+1])
			return nil, err
		}
	}
	return func() error { return restoreFiles(backups) }, nil
}

// snapshotFile запоминает текущее содержимое и права файла.
func snapshotFile(path string) (fileBackup, error) {
	backup := fileBackup{path: path}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return backup, nil
		}
		return fileBackup{}, fmt.Errorf("stat %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileBackup{}, fmt.Errorf("read %s: %w", path, err)
	}
	backup.data = data
	backup.mode = info.Mode().Perm()
	backup.existed = true
	return backup, nil
}

// restoreFiles восстанавливает файлы в обратном порядке.
func restoreFiles(backups []fileBackup) error {
	var errs []error
	for i := len(backups) - 1; i >= 0; i-- {
		backup := backups[i]
		if !backup.existed {
			if err := os.Remove(backup.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove %s: %w", backup.path, err))
			}
			continue
		}
		if err := writeFileAtomic(backup.path, backup.data, backup.mode); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", backup.path, err))
		}
	}
	return errors.Join(errs...)
}

// writeFileAtomic пишет файл через временный файл в той же директории и
// переименование. Права выставляются до публикации файла.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".cms-agent-*")
	if err != nil {
		return fmt.Errorf("create temporary file for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("chmod temporary file for %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temporary file for %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file for %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
