#ifndef ANALYZER_H
#define ANALYZER_H

#include <netinet/ip.h>
#include <netinet/tcp.h>


void init_analyzer();

// The main detection logic
void analyze_packet(struct iphdr *iph, struct tcphdr *tcph);

#endif
