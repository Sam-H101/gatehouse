package connectors

// BridgeFiles is what the page about a bridge makes of a form: its two files, and what comes back as names of secrets.
func BridgeFiles(name, image, command, variables, secrets, version string) (compose, values, back string, err error) {
	f := bridgeFields{Name: name, Image: image, Command: command, Variables: variables, Secrets: secrets}
	b, err := f.read(version)
	if err != nil {
		return "", "", f.Secrets, err
	}
	return b.compose(), b.values(), f.Secrets, nil
}
