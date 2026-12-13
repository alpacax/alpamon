package identity

import "os"

// Linux applies the group mode mask to ACL entries for other users and groups.
func checkUnixACL(*os.File) error { return nil }

func checkAncestorACL(string) error { return nil }
