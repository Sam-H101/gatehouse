package config

import "time"

// Datanode keeps workspaces and Git mirrors on its volume, and runs git for them. It has no database and decides nothing about rights, but it keeps to its own
// limits whatever the gateway asks for.
type Datanode struct {
	// DataDir is the volume for both. Only this process may use it.
	DataDir string `yaml:"data_dir" required:"datanode"`
	// Mounts are existing shares that can become a workspace, as name: directory.
	Mounts map[string]string `yaml:"mounts"`
	// Git is the path of the git program.
	Git string `yaml:"git" required:"datanode"`
	// Worker is the path of the gatehouse-worker program.
	Worker string `yaml:"worker" required:"datanode"`
	// GitTimeout ends a git query that takes longer.
	GitTimeout time.Duration `yaml:"git_timeout" range:"1s..10m"`
	// Syncs is how many repositories are updated at once. Those of one project get a part of the places only, so that its slow Git hosts do not stop the
	// others. The same holds for queries about one repository, and for transfers of one workspace.
	Syncs int `yaml:"syncs" range:"1..64"`
	// Queries is how many git queries run at once.
	Queries int `yaml:"queries" range:"1..1024"`
	// Transfers is how many files of workspaces are read or written at once. Searches have places of their own, one less than there are processors.
	Transfers int `yaml:"transfers" range:"1..4096"`
}
