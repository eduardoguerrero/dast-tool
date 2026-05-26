VERSION   ?= dev
COMMIT    ?= local
DATE      ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS   := -w -s \
             -X dast-tool/command.Version=$(VERSION) \
             -X dast-tool/command.Commit=$(COMMIT) \
             -X dast-tool/command.BuildDate=$(DATE)

CLI_PKG  := ./scanner
DIST     := dist

.PHONY: build build-linux build-windows build-darwin run test clean

# builds the CLI tool for the current platform

build:
	@mkdir -p $(DIST)
	go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST)/dast-tool $(CLI_PKG)

build-linux:
	@mkdir -p $(DIST)
	GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST)/dast-tool-linux   $(CLI_PKG)

build-windows:
	@mkdir -p $(DIST)
	GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST)/dast-tool.exe     $(CLI_PKG)

build-darwin:
	@mkdir -p $(DIST)
	GOOS=darwin  GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST)/dast-tool-darwin  $(CLI_PKG)

run: build
	$(DIST)/dast-tool \
		$(ARGS)

test:
	(cd dast-analysis && go test -race ./...)
	(cd scanner && go test -race ./...)

vet:
	go vet -C dast-analysis ./...
	go vet -C scanner ./...

clean:
	rm -rf $(DIST)
