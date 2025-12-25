#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

#include "analyzer.h"
#include "logger.h"

int main()
{
  printf(" --- Starting NetGuard ---\n");

  init_analyzer();

  // Create a raw socket
  int socket_raw = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));

  if (socket_raw < 0)
  {
    perror("Socket Error");
    return 1;
  }

  unsigned char buffer[65536];
  struct sockaddr saddr;
  int saddr_len = sizeof(saddr);

  while (1)
  {
    // Receive data from the socket
    int data_size = recvfrom(socket_raw, buffer, 65536, 0, &saddr, (socklen_t*)&saddr_len);

    if (data_size < 0)
    {
      printf("Failed to receive packets.\n");
      return 1;
    }

    // Parse Ethernet Header (Layer 2)
    struct ethhdr *eth = (struct ethhdr *)buffer;

    if (ntohs(eth->h_proto) == ETH_P_IP)
    {
      // Parse IP Header (Layer 3)
      struct iphdr *iph = (struct iphdr *)(buffer + sizeof(struct ethhdr));
      unsigned short ip_head_len = iph->ihl * 4; // iph->ihl is in 32-bit words, so we multiply by 4 to get bytes

      if (iph->protocol == IPPROTO_TCP)
      {
        struct tcphdr *tcph = (struct tcphdr *)(buffer + sizeof(struct ethhdr) + ip_head_len);

        int tcp_head_len = tcph->doff * 4;
        int header_size = sizeof(struct ethhdr) + ip_head_len + tcp_head_len;

        log_packet(iph, tcph, buffer, data_size, header_size);

        analyze_packet(iph, tcph);
      }
    }
  }

  close(socket_raw);
  return 0;
}
