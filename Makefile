CC = gcc
CFLAGS = -Wall -Wextra -I src

TARGET = netguard

SRCS = src/main.c src/analyzer.c src/logger.c

all:
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET)

clean:
	rm -f $(TARGET)
	