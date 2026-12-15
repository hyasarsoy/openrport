package pairing

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/hashicorp/go-version"
)

// archiveNameRegexp matches the client archives as they are named in a release,
// for example rport_1.0.2_linux_x86_64.tar.gz or rport_1.0.2_windows_x86_64.zip
var archiveNameRegexp = regexp.MustCompile(`^rport_([0-9A-Za-z][0-9A-Za-z.+~-]*)_(linux|windows)_([0-9a-z]+(?:_[0-9a-z]+)?)\.(tar\.gz|zip)$`)

// Archive is a client archive offered for download.
type Archive struct {
	Name    string
	Version string
	OS      string
	Arch    string
	SHA256  string

	size    int64
	modTime time.Time
}

// Downloads indexes the client archives of a directory.
// Only files listed in the index are served, their checksums are embedded into the installer scripts.
type Downloads struct {
	dir string

	mu     sync.Mutex
	byName map[string]*Archive
}

func NewDownloads(dir string) *Downloads {
	return &Downloads{dir: dir, byName: map[string]*Archive{}}
}

// refresh re-reads the directory. Checksums are computed only for new or changed files.
func (d *Downloads) refresh() error {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		if os.IsNotExist(err) {
			d.byName = map[string]*Archive{}
			return nil
		}
		return err
	}

	found := make(map[string]*Archive, len(entries))
	for _, entry := range entries {
		m := archiveNameRegexp.FindStringSubmatch(entry.Name())
		if m == nil {
			continue
		}
		// symlinks and other special files are never served
		info, err := os.Lstat(filepath.Join(d.dir, entry.Name()))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if (m[2] == "windows") != (m[4] == "zip") {
			continue
		}

		if known, ok := d.byName[entry.Name()]; ok && known.size == info.Size() && known.modTime.Equal(info.ModTime()) {
			found[entry.Name()] = known
			continue
		}

		sum, err := fileSHA256(filepath.Join(d.dir, entry.Name()))
		if err != nil {
			return fmt.Errorf("failed to compute checksum of %s: %w", entry.Name(), err)
		}
		found[entry.Name()] = &Archive{
			Name:    entry.Name(),
			Version: m[1],
			OS:      m[2],
			Arch:    m[3],
			SHA256:  sum,
			size:    info.Size(),
			modTime: info.ModTime(),
		}
	}
	d.byName = found

	return nil
}

// Latest returns the newest archive per architecture for the given operating system, ordered by architecture.
func (d *Downloads) Latest(targetOS string) ([]Archive, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.refresh(); err != nil {
		return nil, err
	}

	newest := map[string]*Archive{}
	for _, a := range d.byName {
		if a.OS != targetOS {
			continue
		}
		if cur, ok := newest[a.Arch]; !ok || isNewer(a.Version, cur.Version) {
			newest[a.Arch] = a
		}
	}

	res := make([]Archive, 0, len(newest))
	for _, a := range newest {
		res = append(res, *a)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Arch < res[j].Arch })

	return res, nil
}

// Path returns the absolute path of an indexed archive.
func (d *Downloads) Path(name string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.refresh(); err != nil {
		return "", false
	}
	if _, ok := d.byName[name]; !ok {
		return "", false
	}

	return filepath.Join(d.dir, name), true
}

func isNewer(candidate, current string) bool {
	cv, errC := version.NewVersion(candidate)
	ov, errO := version.NewVersion(current)
	if errC != nil || errO != nil {
		return candidate > current
	}
	return cv.GreaterThan(ov)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}
