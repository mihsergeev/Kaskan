package main

import "context"

// runInTmpSandbox - только Linux (tmpsandbox_linux.go): на Windows SBOM не строится
func runInTmpSandbox(context.Context) (int, bool) { return 0, false }

// checkServiceTmp - только Linux
func checkServiceTmp() {}
