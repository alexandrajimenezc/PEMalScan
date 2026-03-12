# Makefile para PE MALWARE SCANNER

BINARY_NAME=PEMalScan.exe

build:
	go build -o $(BINARY_NAME) main.go

install: build
	cp $(BINARY_NAME) /usr/local/bin/$(BINARY_NAME)
	chmod +x /usr/local/bin/$(BINARY_NAME)

uninstall:
	rm -f /usr/local/bin/$(BINARY_NAME)

run-scan:
	./$(BINARY_NAME) --scan

run-ui:
	./$(BINARY_NAME) --ui

clean:
	rm -f $(BINARY_NAME)
	rm -f cache/scan_result.json
	rm -f cache/scan_result.old.json

all: build
