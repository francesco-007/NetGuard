#ifndef LOGGER_H
#define LOGGER_H

#include <netinet/ip.h>
#include <netinet/tcp.h>

// Print packet details (IPs, Ports, Payload)
void log_packet(struct iphdr *iph, struct tcphdr *tcph, unsigned char *buffer, int data_size, int header_size);

#endif
