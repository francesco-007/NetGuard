#include "logger.h"
#include <stdio.h>
#include <arpa/inet.h>
#include <string.h>


void print_payload(unsigned char *buffer, int size)
{
  int i;
  for(i=0; i < size; i++)
  {
    if(buffer[i] >= 32 && buffer[i] <= 126)
    {
      printf("%c", buffer[i]);
    }
    else
    {
      printf(".");
    }
  }
  printf("\n");
}

void log_packet(struct iphdr *iph, struct tcphdr *tcph, unsigned char *buffer, int data_size, int header_size)
{
  struct sockaddr_in source, dest;
  source.sin_addr.s_addr = iph->saddr;
  dest.sin_addr.s_addr = iph->daddr;

  char source_ip[20];
  char dest_ip[20];
  strcpy(source_ip, inet_ntoa(source.sin_addr));
  strcpy(dest_ip, inet_ntoa(dest.sin_addr));

  // Filter: Only print HTTP (80) or other interesting traffic
  // Remove this 'if' to see EVERYTHING
  if (ntohs(tcph->dest) == 80 || ntohs(tcph->source) == 80)
  {
    printf("[TCP Log] %s:%d -> %s:%d\n", 
          source_ip, ntohs(tcph->source), 
          dest_ip, ntohs(tcph->dest));

    int payload_size = data_size - header_size;
    if (payload_size > 0)
    {
      printf("   Payload: ");
      print_payload(buffer + header_size, payload_size);
    }
    printf("---------------------------------------\n");
  }
}
