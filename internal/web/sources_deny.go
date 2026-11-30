package web

// deniedFileRoots are trees a file source may never name. Kernel and
// device files hold no log lines, and some expose secrets such as a
// process's environment (/proc/self/environ) or memory.
var deniedFileRoots = []string{"/proc", "/sys", "/dev"}
