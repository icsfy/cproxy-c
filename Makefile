CC ?= gcc
CPPFLAGS += -D_GNU_SOURCE -Iinclude
CFLAGS ?= -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2
ALL_CFLAGS = -std=gnu99 -Wall -Wextra -Wstrict-prototypes -Wmissing-prototypes -Wshadow -Wformat=2 -Werror -fPIE $(CFLAGS) $(EXTRA_CFLAGS)
LDFLAGS ?= -Wl,-z,relro,-z,now -pie
ALL_LDFLAGS = $(LDFLAGS) $(EXTRA_LDFLAGS)
PREFIX ?= /usr/local
BINDIR = $(PREFIX)/bin

TARGET = cproxy
SRCS = src/main.c src/util.c src/cmd.c src/cgroup.c src/iptables.c src/args.c src/proc.c
OBJS = $(SRCS:.c=.o)

all: $(TARGET)

debug:
	$(MAKE) clean
	$(MAKE) EXTRA_CFLAGS="-U_FORTIFY_SOURCE -g -O0 -DDEBUG" all

$(TARGET): $(OBJS)
	$(CC) $(ALL_CFLAGS) -o $(TARGET) $(OBJS) $(ALL_LDFLAGS)

%.o: %.c include/cproxy.h
	$(CC) $(CPPFLAGS) $(ALL_CFLAGS) -c $< -o $@

test: $(TARGET)
	./test.sh

e2e: $(TARGET)
	./e2e_test.sh

install: $(TARGET)
	install -D -m 0755 $(TARGET) $(DESTDIR)$(BINDIR)/$(TARGET)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(TARGET)

clean:
	rm -f $(TARGET) src/*.o *.log vgcore.*
	rm -rf build

.PHONY: all clean install uninstall test e2e debug
