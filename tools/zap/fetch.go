package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// source to plik do pobrania: adres, suma SHA-256 i rozmiar przypięte w kodzie.
type source struct {
	name, url, sha256 string
	size              int64
}

// zapVersion to przypięte wydanie OWASP ZAP (pakiet „Crossplatform”, licencja Apache 2.0).
const zapVersion = "2.17.1"

var zapSource = source{
	name:   "ZAP_" + zapVersion + "_Crossplatform.zip",
	url:    "https://github.com/zaproxy/zaproxy/releases/download/v" + zapVersion + "/ZAP_" + zapVersion + "_Crossplatform.zip",
	sha256: "128968bed4afebc7bc4d6170d34d31927f69e2b52913b164450c8567eef7100e",
	size:   304366443,
}

// jreSources to środowisko Javy dla ZAP (Eclipse Temurin 21, GPLv2 z wyjątkiem Classpath), według GOOS/GOARCH.
var jreSources = map[string]source{
	"darwin/arm64": {
		name:   "OpenJDK21U-jre_aarch64_mac_hotspot_21.0.13.1_2.tar.gz",
		url:    "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_aarch64_mac_hotspot_21.0.13.1_2.tar.gz",
		sha256: "848feb1906c7de79de4f8391636042193fbd46eff86e26299506c4656f62c260",
		size:   47946379,
	},
	"linux/amd64": {
		name:   "OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz",
		url:    "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz",
		sha256: "18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0",
		size:   52190567,
	},
}

func jreSource() (source, error) {
	key := runtime.GOOS + "/" + runtime.GOARCH
	s, ok := jreSources[key]
	if !ok {
		return source{}, fmt.Errorf("no pinned Java runtime for %s; add one to jreSources", key)
	}
	return s, nil
}

// fetch pobiera plik do katalogu dir, jeśli go tam nie ma, i sprawdza sumę. Plik o złej sumie jest usuwany.
func fetch(s source, dir string) (string, error) {
	path := filepath.Join(dir, s.name)
	if sum, err := fileSum(path); err == nil && sum == s.sha256 {
		return path, nil
	}
	fmt.Fprintf(os.Stderr, "zap: downloading %s (%d MB)\n", s.name, s.size>>20)
	resp, err := http.Get(s.url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", s.url, resp.Status)
	}
	tmp := path + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, s.size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && (n != s.size || hex.EncodeToString(h.Sum(nil)) != s.sha256) {
		err = fmt.Errorf("%s: got %d bytes with SHA-256 %x, want %d bytes with %s", s.name, n, h.Sum(nil), s.size, s.sha256)
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return path, os.Rename(tmp, path)
}

func fileSum(path string) (string, error) {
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

// inside zwraca ścieżkę wpisu archiwum w katalogu dest albo błąd, gdy wpis próbuje z niego wyjść.
func inside(dest, name string) (string, error) {
	p := filepath.Join(dest, filepath.FromSlash(name))
	if rel, err := filepath.Rel(dest, p); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(name) {
		return "", fmt.Errorf("archive entry %q leaves the destination", name)
	}
	return p, nil
}

func writeFile(path string, mode os.FileMode, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode.Perm()|0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// unzip rozpakowuje archiwum zip do dest; dowiązań nie tworzy.
func unzip(archive, dest string) error {
	z, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer z.Close()
	for _, e := range z.File {
		p, err := inside(dest, e.Name)
		if err != nil {
			return err
		}
		if e.FileInfo().IsDir() {
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
			continue
		}
		if !e.Mode().IsRegular() {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return err
		}
		err = writeFile(p, e.Mode(), r)
		r.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// untar rozpakowuje archiwum tar.gz do dest; dowiązania symboliczne tworzy tylko wtedy, gdy wskazują do środka.
func untar(archive, dest string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		p, err := inside(dest, h.Name)
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll(p, 0o755)
		case tar.TypeReg:
			err = writeFile(p, os.FileMode(h.Mode), tr)
		case tar.TypeSymlink:
			if _, lerr := inside(dest, filepath.Join(filepath.Dir(h.Name), h.Linkname)); lerr != nil || filepath.IsAbs(h.Linkname) {
				continue
			}
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.Remove(p)
			err = os.Symlink(h.Linkname, p)
		}
		if err != nil {
			return err
		}
	}
}

// install pobiera i rozpakowuje ZAP oraz Javę do dir (raz) i zwraca ścieżki programu java i pliku jar ZAP.
func install(dir string) (java, jar string, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	jre, err := jreSource()
	if err != nil {
		return "", "", err
	}
	for _, s := range []struct {
		src    source
		into   string
		unpack func(string, string) error
	}{{zapSource, "zap", unzip}, {jre, "jre", untar}} {
		archive, err := fetch(s.src, dir)
		if err != nil {
			return "", "", err
		}
		into, done := filepath.Join(dir, s.into), filepath.Join(dir, s.into, ".unpacked-"+s.src.sha256[:12])
		if _, err := os.Stat(done); err != nil {
			os.RemoveAll(into)
			if err := s.unpack(archive, into); err != nil {
				return "", "", fmt.Errorf("unpacking %s: %w", s.src.name, err)
			}
			if err := os.WriteFile(done, nil, 0o644); err != nil {
				return "", "", err
			}
		}
	}
	jar = filepath.Join(dir, "zap", "ZAP_"+zapVersion, "zap-"+zapVersion+".jar")
	if _, err := os.Stat(jar); err != nil {
		return "", "", fmt.Errorf("the ZAP archive has no %s", jar)
	}
	filepath.WalkDir(filepath.Join(dir, "jre"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "java" && filepath.Base(filepath.Dir(p)) == "bin" {
			java = p
			return filepath.SkipAll
		}
		return nil
	})
	if java == "" {
		return "", "", errors.New("the Java archive has no bin/java")
	}
	return java, jar, nil
}
