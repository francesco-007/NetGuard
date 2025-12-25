#include "analyzer.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#define THRESHOLD 5
#define TRACK_SIZE 100


struct SourceEntry {
    unsigned int ip;
    int distinct_ports[20];
    int port_count;
};

static struct SourceEntry scanner_db[TRACK_SIZE];


int is_new_port(struct SourceEntry *entry, int port)
{
  for (int i = 0; i < entry->port_count; i++)
  {
    if(entry->distinct_ports[i] == port)
    {
      return 0;
    }
  }
  return 1;
}

void init_analyzer()
{
  memset(scanner_db, 0, sizeof(scanner_db));
  printf("[*] Analyzer Subsystem Initialized.\n");
}

void analyze_packet(struct iphdr *iph, struct tcphdr *tcph)
{
  if (tcph->syn != 1)
  {
    return;
  }

  int found_idx = -1;
  for (int i = 0; i < TRACK_SIZE; i++)
  {
    if (scanner_db[i].ip == iph->saddr)
    {
      found_idx = i;
      break;
    }
    
    if (scanner_db[i].ip == 0)
    {
      if (found_idx == -1)
      {
        found_idx = i; // Empty slot found
      }
    }
  }

  if (found_idx != -1)
  {
    struct SourceEntry *entry = &scanner_db[found_idx];

    if (entry->ip == 0)
    {
      entry->ip = iph->saddr;
      entry->port_count = 0;
    }

    int dest_port = ntohs(tcph->dest);
    if (is_new_port(entry, dest_port))
    {
      if (entry->port_count < 20)
      {
        entry->distinct_ports[entry->port_count] = dest_port;
        entry->port_count++;
      }

      if (entry->port_count >= THRESHOLD)
      {
        struct sockaddr_in source;
        source.sin_addr.s_addr = entry->ip;

        printf("\033[0;31m");
        printf("[ALERT] PORT SCAN DETECTED! IP: %s has scanned %d ports!\n", inet_ntoa(source.sin_addr), entry->port_count);
        printf("\033[0m");
      }
    }
  }
}
