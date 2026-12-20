package data

import _ "embed"

// BDUMiniGZ contains the embedded, gzip-compressed Russian FSTEC BDU server/network vulnerability dataset.
//
//go:embed bdu_mini.json.gz
var BDUMiniGZ []byte
