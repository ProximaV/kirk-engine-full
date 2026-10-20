.PHONY: all clean

LIBDIR :=  ../libkirk
CC = gcc
CFLAGS = -Wall -Wextra -O2 -g
TARGET = ipl-decrypt
LIBS = -lkirk
OBJS = main.o

all: $(TARGET)

clean:
	rm -f *.o $(TARGET)
	
$(TARGET): $(OBJS)
	$(CC) $(OBJS) -L $(LIBDIR) -o $(TARGET) $(LIBS)


	
	
	
