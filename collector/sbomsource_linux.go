//go:build linux

package main

// Источник файлов для Syft вместо directorysource. Syft обходил дерево filepath.Walk и открывал файлы
// обычным os.Open по пути - при индексе (MIME каждого файла) и при чтении каталогизаторами. Между
// проверкой типа и открытием пользователь сервера или процесс контейнера (его rootfs - тоже дерево SBOM)
// подменял файл на FIFO (open висел бесконечно, слот SBOM держался до перезапуска службы), на ссылку на
// устройство (открытие /dev/watchdog запускает таймер перезагрузки) или каталог пути на ссылку наружу.
// Кроме того, Syft шел по ссылкам за пределы обхода: ссылка из домашнего каталога в /tmp или /proc
// индексировала и открывала файлы там, несмотря на исключения.
//
// Здесь индекс строит safeWalkDir (каталоги от дескриптора родителя, без ссылок и без запрещенных ФС), MIME
// читается из файла, открытого по O_PATH от дескриптора каталога и проверенного (обычный, тот же inode), а
// каталогизаторы читают через safeOpenPath от корня обхода: компоненты по одному, без ссылок (настоящий
// путь в индексе их уже не содержит), только обычный файл не на виртуальной ФС. Ссылки внутри дерева
// попадают в индекс как ссылки, и поиск по путям идет через них так же, как у Syft, но цели вне обхода
// (исключенные каталоги) не индексируются.
//
// Поиск по индексу (FilesByPath, FilesByGlob, ...) повторяет fileresolver.FiletreeResolver Syft
// (github.com/anchore/syft, Apache-2.0): он во внутреннем пакете.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	stereofile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/filetree"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/source"
	"golang.org/x/sys/unix"
)

var (
	_ source.Source       = (*safeDirSource)(nil)
	_ source.PathExcluder = (*safeDirSource)(nil)
	_ file.Resolver       = (*safeResolver)(nil)
)

// safeDirSource - каталог root для Syft (как directorysource с Path = Base = root)
type safeDirSource struct {
	ctx      context.Context
	root     string
	excludes []string
	mu       sync.Mutex
	resolver *safeResolver
}

func newSafeDirSource(ctx context.Context, root string, excludes []string) (*safeDirSource, error) {
	fi, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("unable to stat path=%q: %w", root, err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("given path is not a directory: %q", root)
	}
	return &safeDirSource{ctx: ctx, root: root, excludes: excludes}, nil
}

// ID - как у directorysource без псевдонима: sha256 пути
func (s *safeDirSource) ID() artifact.ID {
	sum := sha256.Sum256([]byte(filepath.Clean(s.root)))
	return artifact.ID(hex.EncodeToString(sum[:]))
}

func (s *safeDirSource) Describe() source.Description {
	return source.Description{
		ID:       string(s.ID()),
		Name:     s.root,
		Metadata: source.DirectoryMetadata{Path: s.root, Base: s.root},
	}
}

// ExcludedPaths - исключения для архивов внутри дерева (Syft применяет их сам)
func (s *safeDirSource) ExcludedPaths() []string {
	return append(append([]string{}, s.excludes...), sbomSkipPatterns()...)
}

func (s *safeDirSource) FileResolver(source.Scope) (file.Resolver, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resolver != nil {
		return s.resolver, nil
	}
	r, err := buildSafeIndex(s.ctx, mounts, s.root, s.excludes)
	if err != nil {
		return nil, fmt.Errorf("unable to create directory resolver: %w", err)
	}
	s.resolver = r
	return r, nil
}

func (s *safeDirSource) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resolver = nil
	return nil
}

// safeIndexHook - для тестов: вызывается перед открытием файла ради MIME при построении индекса
var safeIndexHook func(p string)

// buildSafeIndex строит индекс Syft (дерево и метаданные) обходом safeWalkDir. Исключения - те же, что
// у подсчета перед SBOM (sbomMatcher и sbomSkipName): Syft сверял их через doublestar, правила совпадают
// (TestSBOMSkipNameMatchesSyft).
func buildSafeIndex(ctx context.Context, g *mountGuard, root string, excludes []string) (*safeResolver, error) {
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	if real, err = filepath.Abs(real); err != nil {
		return nil, err
	}
	r := &safeResolver{root: real, guard: g, tree: filetree.New(), index: filetree.NewIndex()}
	match := newSBOMMatcher(excludes)
	base := strings.TrimSuffix(real, "/")
	seen := 0
	err = safeWalkDir(ctx, g, real, sbomPolicy, func(p string, d fs.DirEntry, err error) error {
		if seen++; seen%4096 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		e, _ := d.(*walkEntry)
		if p != real {
			rel := "." + strings.TrimPrefix(p, base)
			if match.match(rel) || sbomSkipName(path.Base(p)) {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		if err != nil || e == nil {
			// каталог, в который обход не зашел (запрещенная ФС, ошибка чтения): сам он уже в индексе
			return nil
		}
		st, serr := e.stat()
		if serr != nil {
			return nil
		}
		r.add(e, p, base, st)
		return nil
	})
	if err != nil {
		return nil, err
	}
	r.search = filetree.NewSearchContext(r.tree, r.index)
	return r, nil
}

type safeResolver struct {
	root   string // настоящий путь корня: дерево хранит пути с этим префиксом, как у Syft
	guard  *mountGuard
	tree   *filetree.FileTree
	index  filetree.Index
	search filetree.Searcher
}

func (r *safeResolver) add(e *walkEntry, p, base string, st *fileStat) {
	md := stereofile.Metadata{
		FileInfo: &statInfo{name: e.name, st: *st}, Path: p, Type: stereofile.TypeFromMode(unixFileMode(st.mode)),
		UserID: int(st.uid), GroupID: int(st.gid),
	}
	var ref *stereofile.Reference
	var err error
	switch st.typ() {
	case unix.S_IFDIR:
		ref, err = r.tree.AddDir(stereofile.Path(p))
	case unix.S_IFREG:
		if ref, err = r.tree.AddFile(stereofile.Path(p)); err == nil {
			md.MIMEType = r.mime(e, p, st)
		}
	case unix.S_IFLNK:
		target, lerr := readlinkAt(e.dirfd, e.name)
		if lerr != nil {
			return
		}
		// как Syft с Base = корню: абсолютная цель - от корня обхода, относительная - от каталога ссылки,
		// но не выше корня
		var dest string
		if strings.HasPrefix(target, "/") {
			dest = path.Join(r.root, path.Clean(target))
		} else {
			dir := strings.TrimPrefix(path.Dir(p), base)
			dest = path.Join(r.root, path.Clean(path.Join("/", dir, target)))
		}
		md.LinkDestination = dest
		ref, err = r.tree.AddSymLink(stereofile.Path(p), stereofile.Path(dest))
	default:
		return // FIFO, сокеты, устройства Syft тоже не индексирует
	}
	if err != nil || ref == nil {
		return
	}
	r.index.Add(*ref, md)
}

// mime - тип содержимого для индекса: файл открывается от дескриптора каталога по O_PATH, проверяется
// (обычный, тот же inode, что при обходе, не на запрещенной ФС) и только потом читается
func (r *safeResolver) mime(e *walkEntry, p string, st *fileStat) string {
	if safeIndexHook != nil {
		safeIndexHook(p)
	}
	fd, err := unix.Openat(e.dirfd, e.name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer unix.Close(fd)
	var now fileStat
	if statAt(fd, "", &now) != nil {
		return ""
	}
	if now.dev != st.dev || now.ino != st.ino {
		return ""
	}
	// файл, смонтированный поверх файла (bind), может лежать на fuse или сетевой ФС
	if t, ok := r.guard.at(p, false); ok && !sbomPolicy.ok(t) {
		return ""
	}
	f, err := reopenRegular(fd, st)
	if err != nil {
		return ""
	}
	defer f.Close()
	return stereofile.MIMEType(f)
}

func readlinkAt(dirfd int, name string) (string, error) {
	for n := 256; n <= 1<<16; n *= 4 {
		buf := make([]byte, n)
		m, err := unix.Readlinkat(dirfd, name, buf)
		if err != nil {
			return "", err
		}
		if m < n {
			return string(buf[:m]), nil
		}
	}
	return "", unix.ENAMETOOLONG
}

// requestPath - путь пользователя Syft (от корня обхода) в путь дерева
func (r *safeResolver) requestPath(userPath string) string {
	return path.Join(r.root, path.Join("/", userPath))
}

// requestGlob - как ChrootContext.ToNativeGlob Syft: шаблон с ведущей * не трогается, иначе начало до
// первой * переносится под корень
func (r *safeResolver) requestGlob(pattern string) string {
	parts := strings.Split(pattern, "*")
	if len(parts) == 0 || parts[0] == "" {
		return pattern
	}
	if len(parts) == 1 {
		return r.requestPath(pattern)
	}
	prefix := path.Join(r.root, path.Join("/", parts[0]))
	if strings.HasSuffix(parts[0], "/") {
		prefix = strings.TrimRight(prefix, "/") + "/"
	}
	parts[0] = prefix
	return strings.Join(parts, "*")
}

// responsePath - путь дерева в путь для SBOM: без префикса корня. Как у Syft, при корне "/" путь выходит
// без ведущей косой (usr/bin/x)
func (r *safeResolver) responsePath(p string) string {
	return strings.TrimPrefix(p, r.root)
}

func (r *safeResolver) HasPath(userPath string) bool {
	return r.tree.HasPath(stereofile.Path(r.requestPath(userPath)))
}

func (r *safeResolver) FilesByPath(userPaths ...string) ([]file.Location, error) {
	out := make([]file.Location, 0)
	for _, userPath := range userPaths {
		req := r.requestPath(userPath)
		ref, err := r.search.SearchByPath(req, filetree.FollowBasenameLinks)
		if err != nil || !ref.HasReference() {
			continue
		}
		entry, err := r.index.Get(*ref.Reference)
		if err != nil || entry.IsDir() {
			continue
		}
		out = append(out, file.NewVirtualLocationFromDirectory(r.responsePath(string(ref.RealPath)), r.responsePath(req), *ref.Reference))
	}
	return out, nil
}

func (r *safeResolver) FilesByGlob(patterns ...string) ([]file.Location, error) {
	seen := stereofile.NewFileReferenceSet()
	out := make([]file.Location, 0)
	for _, pattern := range patterns {
		refs, err := r.search.SearchByGlob(r.requestGlob(pattern), filetree.FollowBasenameLinks)
		if err != nil {
			return nil, err
		}
		for _, ref := range refs {
			if !ref.HasReference() || seen.Contains(*ref.Reference) {
				continue
			}
			entry, err := r.index.Get(*ref.Reference)
			if err != nil {
				return nil, fmt.Errorf("unable to get file metadata for reference %s: %w", ref.RealPath, err)
			}
			if entry.IsDir() {
				continue
			}
			seen.Add(*ref.Reference)
			out = append(out, file.NewVirtualLocationFromDirectory(r.responsePath(string(ref.RealPath)),
				r.responsePath(string(ref.RequestPath)), *ref.Reference))
		}
	}
	return out, nil
}

func (r *safeResolver) FilesByMIMEType(types ...string) ([]file.Location, error) {
	seen := stereofile.NewFileReferenceSet()
	out := make([]file.Location, 0)
	refs, err := r.search.SearchByMIMEType(types...)
	if err != nil {
		return nil, err
	}
	for _, ref := range refs {
		if !ref.HasReference() || seen.Contains(*ref.Reference) {
			continue
		}
		seen.Add(*ref.Reference)
		out = append(out, file.NewVirtualLocationFromDirectory(r.responsePath(string(ref.RealPath)),
			r.responsePath(string(ref.RequestPath)), *ref.Reference))
	}
	return out, nil
}

func (r *safeResolver) RelativeFileByPath(_ file.Location, p string) *file.Location {
	locs, err := r.FilesByPath(p)
	if err != nil || len(locs) == 0 {
		return nil
	}
	return &locs[0]
}

func (r *safeResolver) AllLocations(ctx context.Context) <-chan file.Location {
	out := make(chan file.Location)
	go func() {
		defer close(out)
		for _, ref := range r.tree.AllFiles(stereofile.AllTypes()...) {
			select {
			case <-ctx.Done():
				return
			case out <- file.NewLocationFromDirectory(r.responsePath(string(ref.RealPath)), "", ref):
			}
		}
	}()
	return out
}

func (r *safeResolver) FileMetadataByLocation(loc file.Location) (file.Metadata, error) {
	entry, err := r.index.Get(loc.Reference())
	if err != nil {
		return file.Metadata{}, fmt.Errorf("location: %+v : %w", loc, os.ErrNotExist)
	}
	return entry.Metadata, nil
}

func (r *safeResolver) FileContentsByLocation(loc file.Location) (io.ReadCloser, error) {
	if loc.RealPath == "" {
		return nil, errors.New("empty path given")
	}
	entry, err := r.index.Get(loc.Reference())
	if err != nil {
		return nil, err
	}
	if entry.Type == stereofile.TypeDirectory {
		return nil, fmt.Errorf("cannot read contents of non-file %q", loc.Reference().RealPath)
	}
	return &safeLazyFile{r: r, real: string(loc.Reference().RealPath)}, nil
}

// safeOpenHook - для тестов: вызывается перед открытием файла для каталогизатора
var safeOpenHook func(p string)

// open - файл индекса для каталогизатора: путь от корня по одному компоненту без ссылок, только обычный
// файл не на виртуальной ФС и не на fuse (сетевая допустима: бездисковый сервер с корнем на NFS)
func (r *safeResolver) open(real string) (*os.File, error) {
	if safeOpenHook != nil {
		safeOpenHook(real)
	}
	rel := strings.TrimPrefix(real, r.root)
	if rel == real && r.root != "/" {
		return nil, &os.PathError{Op: "open", Path: real, Err: errOutsideOfRoot}
	}
	fd, _, _, err := safeOpenPath(r.guard, r.root, rel, false, fsPolicy{sbom: true, allowNetwork: true})
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := checkFS(fd, true); err != nil && !errors.Is(err, unix.EBADF) {
		return nil, &os.PathError{Op: "open", Path: real, Err: err}
	}
	f, err := reopenRegular(fd, nil)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: real, Err: err}
	}
	if err := checkFS(int(f.Fd()), true); err != nil {
		f.Close()
		return nil, &os.PathError{Op: "open", Path: real, Err: err}
	}
	return f, nil
}

var errOutsideOfRoot = errors.New("path is outside of the scanned directory")

// safeLazyFile - как LazyReadCloser stereoscope: файл открывается при первом чтении (каталогизаторы
// набирают читатели заранее), ReadAt и Seek - чтобы бинарники читались с диска, а не в память целиком
type safeLazyFile struct {
	r    *safeResolver
	real string
	f    *os.File
}

func (l *safeLazyFile) file() (*os.File, error) {
	if l.f == nil {
		f, err := l.r.open(l.real)
		if err != nil {
			return nil, err
		}
		l.f = f
	}
	return l.f, nil
}

func (l *safeLazyFile) Read(b []byte) (int, error) {
	f, err := l.file()
	if err != nil {
		return 0, err
	}
	return f.Read(b)
}

func (l *safeLazyFile) ReadAt(b []byte, off int64) (int, error) {
	f, err := l.file()
	if err != nil {
		return 0, err
	}
	return f.ReadAt(b, off)
}

func (l *safeLazyFile) Seek(off int64, whence int) (int64, error) {
	f, err := l.file()
	if err != nil {
		return 0, err
	}
	return f.Seek(off, whence)
}

func (l *safeLazyFile) Close() error {
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	if errors.Is(err, os.ErrClosed) {
		err = nil
	}
	return err
}
