CC = gcc
CFLAGS = -Wall -Wextra -Iinclude -O2
LDFLAGS = -lws2_32 -liphlpapi

SRC = src/main.c \
      src/firewall_engine.c \
      src/packet_filter.c \
      src/config.c \
      src/logging.c \
      src/network_monitor.c \
      src/rule_manager.c

TARGET = bin/fwc.exe

all: $(TARGET)

$(TARGET): $(SRC)
	@if not exist bin mkdir bin
	@if not exist logs mkdir logs
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET) $(LDFLAGS)

clean:
	@if exist bin\fwc.exe del /f /q bin\fwc.exe
	@if exist bin rmdir bin

.PHONY: all clean
