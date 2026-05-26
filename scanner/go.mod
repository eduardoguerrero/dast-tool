module dast-tool

go 1.22

require (
	dast-tool/dast-analysis v0.0.0-00010101000000-000000000000
	github.com/rs/zerolog v1.33.0
	github.com/spf13/cobra v1.8.1
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/mattn/go-colorable v0.1.13 // indirect
	github.com/mattn/go-isatty v0.0.19 // indirect
	github.com/spf13/pflag v1.0.5 // indirect
	github.com/stretchr/testify v1.9.0 // indirect
	github.com/zaproxy/zap-api-go v0.0.0-20231219145106-e9ebb9695484 // indirect
	golang.org/x/sys v0.12.0 // indirect
)

replace dast-tool/dast-analysis => ../dast-analysis
