# TCP header fuzzer

Is a simple fuzzer written in C to quickly mess around with
TCP/IP stack of software. As is, the software iterates through
different possible flag, offset, and other header values in a simple
iterative loop bundle. For more effective results, do play around with the
IP header fields, and set some interesting flag, offset, ws, or other options
manually in the source code.

Current iteration of the published fuzzer is still relatively unpolished, 
but it's still been enough to break a few non-standard TCP/IP stacks over direct point-to-point
connection.

## Building

```
$ mkdir build
$ cmake ../
$ make
```
