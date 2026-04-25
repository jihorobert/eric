.PHONY: build clean

build:
	go generate ./...
	go build -o bin/session-metrics .

clean:
	rm -rf bin
	rm -f bpf_bpfel.go bpf_bpfeb.go
	rm -f bpf_bpfel.o bpf_bpfeb.o

