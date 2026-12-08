/*
File:    helpers_io.go
Version: 1.6.0
Last Updated: 03-Dec-2026 09:12 CET
Description:
  Shared atomic disk-I/O, JSON, and gob serialization primitives for sdproxy.

Changes:
  1.6.0 - [CLEANUP/DEDUP] Removed single-caller `loadCompiledPolicyGob` wrapper
          and moved ASN binary cache serialization into `identity_asn.go` (using
          native `netip.Addr` binary marshaling without `AsnRangeGob` string
          conversion slices).
  1.5.0 - [OPTIMIZE/DEDUP] Unified `atomicWrite` and `atomicWriteBuf` behind
          `atomicWriteFile`, and added `loadJSONFile` and `saveJSONAtomic`.
  1.4.0 - [FIX] Enabled binary cache corruption warnings when `logSystem` or
          `logIdentity` is active.
  1.3.0 - [FIX] Replaced generic `loadGob` and `saveGob` declarations with
          `loadGobInto` and `saveGob`.
  1.2.0 - [FIX] Added `loadCompiledPolicyGob` non-generic helper.
  1.1.0 - [SECURITY/FIX] Unique temp-file creation via `os.CreateTemp`.
  1.0.0 - Initial extraction.
*/

package main

import (
	"bufio"
	"encoding/gob"
	"encoding/json"
	"os"
	"path/filepath"
)

func syncDirForFile(filePath string) {
	if d, err := os.Open(filepath.Dir(filePath)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func atomicWriteFile(path string, perm os.FileMode, fn func(*os.File) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()

	fail := func(e error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return e
	}

	if err := fn(f); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDirForFile(path)
	return nil
}

func atomicWrite(path string, data []byte, perm os.FileMode) error {
	return atomicWriteFile(path, perm, func(f *os.File) error {
		_, err := f.Write(data)
		return err
	})
}

func atomicWriteBuf(path string, perm os.FileMode, fn func(*bufio.Writer) error) error {
	return atomicWriteFile(path, perm, func(f *os.File) error {
		bw := bufio.NewWriterSize(f, 64*1024)
		if err := fn(bw); err != nil {
			return err
		}
		return bw.Flush()
	})
}

func loadJSONFile(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

func saveJSONAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return atomicWrite(path, b, 0644)
}

func loadGobInto(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return gob.NewDecoder(bufio.NewReaderSize(f, 64*1024)).Decode(dst)
}

func saveGob(path string, v any) error {
	return atomicWriteBuf(path, 0644, func(bw *bufio.Writer) error {
		return gob.NewEncoder(bw).Encode(v)
	})
}
