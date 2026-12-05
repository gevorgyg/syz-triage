# syz-executor refuses to talk to a manager built from a different syzkaller
# revision, so stamp the same revision syzkaller's own Makefile uses.
SYZ := ../syzkaller
REV := $(shell git -C $(SYZ) rev-parse HEAD)$(if $(shell git -C $(SYZ) diff --shortstat),+)

.PHONY: syz-triage
syz-triage:
	go build -ldflags "-X github.com/google/syzkaller/prog.GitRevision=$(REV)" -o syz-triage .
