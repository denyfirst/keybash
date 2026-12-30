package identity

import (
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"
)

// Server folders (docs/adr/0017-server-folders.md). Folders arrange servers
// on the pages and change nothing else: no target, identity, account,
// access or session. The list is one record in the installation namespace,
// sealed like the update and backup settings, and a server names its folder
// on its own record.
var foldersKey = []byte("folders")

const (
	maxFolders     = 64
	maxFolderName  = 60        // characters
	maxFolderStore = 48 * 1024 // the list's record, written and read: 64 of the longest names fit
)

// serverFolder is one folder: what an administrator named it, who set that,
// and when.
type serverFolder struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	SetBy string `json:"set_by"`
	Set   int64  `json:"set"`
}

type folderList struct {
	Folders []serverFolder `json:"folders"`
}

// folderName is a folder's name as an administrator types it: a server's
// name rules, at most 60 characters.
func folderName(name string) bool { return serverName(name) && keptFolderName(name) }

// keptFolderName is one as a record may hold it (see label).
func keptFolderName(name string) bool {
	return keptName(name, maxServerName) && utf8.RuneCountInString(name) <= maxFolderName
}

// valid: at most 64, each with an ID and a name of its own, ignoring case.
func (l folderList) valid() bool {
	if len(l.Folders) > maxFolders {
		return false
	}
	ids, names := make(map[string]bool, len(l.Folders)), make(map[string]bool, len(l.Folders))
	for _, f := range l.Folders {
		key := strings.ToLower(f.Name)
		if !validID(f.ID) || !keptFolderName(f.Name) || !validID(f.SetBy) || f.Set <= 0 || ids[f.ID] || names[key] {
			return false
		}
		ids[f.ID], names[key] = true, true
	}
	return true
}

func (l folderList) find(id string) int {
	return slices.IndexFunc(l.Folders, func(f serverFolder) bool { return f.ID == id })
}

// taken reports whether another folder than except has name, ignoring case.
func (l folderList) taken(name, except string) bool {
	return slices.ContainsFunc(l.Folders, func(f serverFolder) bool { return f.ID != except && strings.EqualFold(f.Name, name) })
}

// sorted is the list in name order, as every page shows it.
func (l folderList) sorted() []serverFolder {
	list := slices.Clone(l.Folders)
	slices.SortFunc(list, func(a, b serverFolder) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return list
}

// folders reads the list and its revision. None kept is an empty list.
func (s *Store) folders(tx *bolt.Tx) (folderList, uint64, error) {
	b := tx.Bucket(installationBucket)
	if b == nil || b.Get(foldersKey) == nil {
		return folderList{}, 0, nil
	}
	plain, revision, e := s.unseal("installation", s.instance, s.instance, b.Get(foldersKey))
	if e != nil {
		return folderList{}, 0, e
	}
	defer clear(plain)
	var l folderList
	if decodeRecord(plain, &l, maxFolderStore) != nil || !l.valid() {
		return folderList{}, 0, errRefused
	}
	return l, revision, nil
}

func (s *Store) listFolders() (folderList, error) {
	var l folderList
	e := s.view(func(tx *bolt.Tx) error { var e error; l, _, e = s.folders(tx); return e })
	return l, e
}

// putFolders seals the list at its next revision. Nothing is stored that
// could not be read back.
func (s *Store) putFolders(tx *bolt.Tx, l folderList, revision uint64) error {
	if !l.valid() || revision >= 1<<31 {
		return errRefused
	}
	plain, e := json.Marshal(l)
	if e != nil {
		return errRefused
	}
	defer clear(plain)
	if len(plain) > maxFolderStore {
		return errRefused
	}
	b, e := tx.CreateBucketIfNotExists(installationBucket)
	if e != nil {
		return errRefused
	}
	sealed, e := s.seal(tx, "installation", s.instance, s.instance, revision+1, plain)
	if e != nil {
		return errRefused
	}
	return b.Put(foldersKey, sealed)
}

// noteDetail sets one detail on every note an administrator's change
// records, inside its transaction: what only the store knows then, such as
// a folder's old name.
func noteDetail(notes []activityEntry, key, value string) {
	for i := range notes {
		if notes[i].Detail == nil {
			notes[i].Detail = make(map[string]string)
		}
		notes[i].Detail[key] = value
	}
}

// addFolder makes a folder. errDuplicate: another has the name, ignoring
// case; errRefused: there are 64 already.
func (s *Store) addFolder(actor, name string, now time.Time, notes ...activityEntry) (string, error) {
	if !folderName(name) {
		return "", errRefused
	}
	id, e := randomID()
	if e != nil {
		return "", e
	}
	e = s.changeServers(actor, func(tx *bolt.Tx) error {
		l, revision, e := s.folders(tx)
		if e != nil {
			return errRefused
		}
		if l.taken(name, "") {
			return errDuplicate
		}
		if len(l.Folders) >= maxFolders {
			return errRefused
		}
		l.Folders = append(l.Folders, serverFolder{ID: id, Name: name, SetBy: actor, Set: now.Unix()})
		return s.putFolders(tx, l, revision)
	}, notes...)
	if e != nil {
		return "", e
	}
	return id, nil
}

// renameFolder gives a folder a new name. Its entry says the old one too.
func (s *Store) renameFolder(actor, id, name string, now time.Time, notes ...activityEntry) error {
	if !validID(id) || !folderName(name) {
		return errRefused
	}
	return s.changeServers(actor, func(tx *bolt.Tx) error {
		l, revision, e := s.folders(tx)
		if e != nil {
			return errRefused
		}
		at := l.find(id)
		switch {
		case at < 0:
			return errMissing
		case l.Folders[at].Name == name:
			return errUnchanged
		case l.taken(name, id):
			return errDuplicate
		}
		noteDetail(notes, "name", l.Folders[at].Name)
		l.Folders[at].Name, l.Folders[at].SetBy, l.Folders[at].Set = name, actor, now.Unix()
		return s.putFolders(tx, l, revision)
	}, notes...)
}

// removeFolder deletes a folder. Its servers move out of it in the same
// transaction and lose nothing else. Its entry says its name.
func (s *Store) removeFolder(actor, id string, notes ...activityEntry) error {
	if !validID(id) {
		return errRefused
	}
	return s.changeServers(actor, func(tx *bolt.Tx) error {
		l, revision, e := s.folders(tx)
		if e != nil {
			return errRefused
		}
		at := l.find(id)
		if at < 0 {
			return errMissing
		}
		list, e := s.servers(tx)
		if e != nil {
			return errRefused
		}
		for _, w := range list {
			if w.Folder != id {
				continue
			}
			w.Folder = ""
			if s.saveServer(tx, w) != nil {
				return errRefused
			}
		}
		noteDetail(notes, "name", l.Folders[at].Name)
		l.Folders = slices.Delete(l.Folders, at, at+1)
		return s.putFolders(tx, l, revision)
	}, notes...)
}

// setServerFolder moves a server into a folder, or out of one when folder
// is "". Its entry names the folder it moved into.
func (s *Store) setServerFolder(actor, server, folder string, notes ...activityEntry) error {
	if !validID(server) || folder != "" && !validID(folder) {
		return errRefused
	}
	return s.changeServers(actor, func(tx *bolt.Tx) error {
		w, e := s.server(tx, server)
		if e != nil || w.Removed {
			return errMissing
		}
		if w.Folder == folder {
			return errUnchanged
		}
		if folder != "" {
			l, _, e := s.folders(tx)
			if e != nil {
				return errRefused
			}
			at := l.find(folder)
			if at < 0 {
				return errMissing
			}
			noteDetail(notes, "to", l.Folders[at].Name)
		}
		w.Folder = folder
		return s.saveServer(tx, w)
	}, notes...)
}
