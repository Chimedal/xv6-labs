#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#include "fs.h"
#include "sleeplock.h"
#include "file.h"
#include "net.h"

// xv6's ethernet and IP addresses
static uint8 local_mac[ETHADDR_LEN] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
static uint32 local_ip = MAKE_IP_ADDR(10, 0, 2, 15);

// qemu host's ethernet address.
static uint8 host_mac[ETHADDR_LEN] = { 0x52, 0x55, 0x0a, 0x00, 0x02, 0x02 };

static struct spinlock netlock;

// 每个端口的数据包队列
#define MAX_QUEUE_SIZE 16
#define MAX_PORTS 32

struct pkt_queue {
  char *packets[MAX_QUEUE_SIZE];  // 数据包缓冲区指针数组
  int lengths[MAX_QUEUE_SIZE];    // 每个数据包的长度
  int head;                        // 队列头
  int tail;                        // 队列尾
  int count;                       // 队列中的数据包数量
};

struct port_binding {
  int port;                        // 端口号，0表示未使用
  struct pkt_queue queue;          // 该端口的数据包队列
};

static struct port_binding port_table[MAX_PORTS];

void
netinit(void)
{
  initlock(&netlock, "netlock");
  
  // 初始化端口表
  for(int i = 0; i < MAX_PORTS; i++) {
    port_table[i].port = 0;  // 0表示未绑定
    port_table[i].queue.head = 0;
    port_table[i].queue.tail = 0;
    port_table[i].queue.count = 0;
  }
}


//
// bind(int port)
// prepare to receive UDP packets address to the port,
// i.e. allocate any queues &c needed.
//
uint64
sys_bind(void)
{
  int port;
  
  // 获取端口号参数
  argint(0, &port);
  
  acquire(&netlock);
  
  // 检查端口是否已经绑定
  for(int i = 0; i < MAX_PORTS; i++) {
    if(port_table[i].port == port) {
      // 端口已经绑定
      release(&netlock);
      return 0;
    }
  }
  
  // 查找空闲的端口表项
  for(int i = 0; i < MAX_PORTS; i++) {
    if(port_table[i].port == 0) {
      // 找到空闲表项，绑定端口
      port_table[i].port = port;
      port_table[i].queue.head = 0;
      port_table[i].queue.tail = 0;
      port_table[i].queue.count = 0;
      release(&netlock);
      return 0;
    }
  }
  
  // 端口表已满
  release(&netlock);
  return -1;
}

//
// unbind(int port)
// release any resources previously created by bind(port);
// from now on UDP packets addressed to port should be dropped.
//
uint64
sys_unbind(void)
{
  //
  // Optional: Your code here.
  //

  return 0;
}

//
// recv(int dport, int *src, short *sport, char *buf, int maxlen)
// if there's a received UDP packet already queued that was
// addressed to dport, then return it.
// otherwise wait for such a packet.
//
// sets *src to the IP source address.
// sets *sport to the UDP source port.
// copies up to maxlen bytes of UDP payload to buf.
// returns the number of bytes copied,
// and -1 if there was an error.
//
// dport, *src, and *sport are host byte order.
// bind(dport) must previously have been called.
//
uint64
sys_recv(void)
{
  int dport;
  uint64 src_addr, sport_addr, buf_addr;
  int maxlen;
  
  // 获取参数
  argint(0, &dport);
  argaddr(1, &src_addr);
  argaddr(2, &sport_addr);
  argaddr(3, &buf_addr);
  argint(4, &maxlen);
  
  struct proc *p = myproc();
  
  acquire(&netlock);
  
  // 查找绑定的端口
  int port_idx = -1;
  for(int i = 0; i < MAX_PORTS; i++) {
    if(port_table[i].port == dport) {
      port_idx = i;
      break;
    }
  }
  
  if(port_idx < 0) {
    // 端口未绑定
    release(&netlock);
    return -1;
  }
  
  struct pkt_queue *q = &port_table[port_idx].queue;
  
  // 等待数据包到达
  while(q->count == 0) {
    sleep(q, &netlock);
  }
  
  // 从队列中取出一个数据包
  char *pkt = q->packets[q->head];
  q->head = (q->head + 1) % MAX_QUEUE_SIZE;
  q->count--;
  
  release(&netlock);
  
  // 解析以太网头部
  struct eth *eth_hdr = (struct eth *)pkt;
  
  // 解析IP头部
  struct ip *ip_hdr = (struct ip *)(eth_hdr + 1);
  uint32 src_ip = ntohl(ip_hdr->ip_src);
  
  // 解析UDP头部
  struct udp *udp_hdr = (struct udp *)(ip_hdr + 1);
  uint16 src_port = ntohs(udp_hdr->sport);
  
  // UDP payload
  char *payload = (char *)(udp_hdr + 1);
  int udp_payload_len = ntohs(udp_hdr->ulen) - sizeof(struct udp);
  
  // 限制拷贝长度
  int copy_len = udp_payload_len;
  if(copy_len > maxlen) {
    copy_len = maxlen;
  }
  
  // 拷贝数据到用户空间
  if(copyout(p->pagetable, buf_addr, payload, copy_len) < 0) {
    kfree(pkt);
    return -1;
  }
  
  // 拷贝源IP地址到用户空间
  if(copyout(p->pagetable, src_addr, (char *)&src_ip, sizeof(src_ip)) < 0) {
    kfree(pkt);
    return -1;
  }
  
  // 拷贝源端口号到用户空间
  if(copyout(p->pagetable, sport_addr, (char *)&src_port, sizeof(src_port)) < 0) {
    kfree(pkt);
    return -1;
  }
  
  // 释放数据包缓冲区
  kfree(pkt);
  
  return copy_len;
}

// This code is lifted from FreeBSD's ping.c, and is copyright by the Regents
// of the University of California.
static unsigned short
in_cksum(const unsigned char *addr, int len)
{
  int nleft = len;
  const unsigned short *w = (const unsigned short *)addr;
  unsigned int sum = 0;
  unsigned short answer = 0;

  /*
   * Our algorithm is simple, using a 32 bit accumulator (sum), we add
   * sequential 16 bit words to it, and at the end, fold back all the
   * carry bits from the top 16 bits into the lower 16 bits.
   */
  while (nleft > 1)  {
    sum += *w++;
    nleft -= 2;
  }

  /* mop up an odd byte, if necessary */
  if (nleft == 1) {
    *(unsigned char *)(&answer) = *(const unsigned char *)w;
    sum += answer;
  }

  /* add back carry outs from top 16 bits to low 16 bits */
  sum = (sum & 0xffff) + (sum >> 16);
  sum += (sum >> 16);
  /* guaranteed now that the lower 16 bits of sum are correct */

  answer = ~sum; /* truncate to 16 bits */
  return answer;
}

//
// send(int sport, int dst, int dport, char *buf, int len)
//
uint64
sys_send(void)
{
  struct proc *p = myproc();
  int sport;
  int dst;
  int dport;
  uint64 bufaddr;
  int len;

  argint(0, &sport);
  argint(1, &dst);
  argint(2, &dport);
  argaddr(3, &bufaddr);
  argint(4, &len);

  int total = len + sizeof(struct eth) + sizeof(struct ip) + sizeof(struct udp);
  if(total > PGSIZE)
    return -1;

  char *buf = kalloc();
  if(buf == 0){
    printf("sys_send: kalloc failed\n");
    return -1;
  }
  memset(buf, 0, PGSIZE);

  struct eth *eth = (struct eth *) buf;
  memmove(eth->dhost, host_mac, ETHADDR_LEN);
  memmove(eth->shost, local_mac, ETHADDR_LEN);
  eth->type = htons(ETHTYPE_IP);

  struct ip *ip = (struct ip *)(eth + 1);
  ip->ip_vhl = 0x45; // version 4, header length 4*5
  ip->ip_tos = 0;
  ip->ip_len = htons(sizeof(struct ip) + sizeof(struct udp) + len);
  ip->ip_id = 0;
  ip->ip_off = 0;
  ip->ip_ttl = 100;
  ip->ip_p = IPPROTO_UDP;
  ip->ip_src = htonl(local_ip);
  ip->ip_dst = htonl(dst);
  ip->ip_sum = in_cksum((unsigned char *)ip, sizeof(*ip));

  struct udp *udp = (struct udp *)(ip + 1);
  udp->sport = htons(sport);
  udp->dport = htons(dport);
  udp->ulen = htons(len + sizeof(struct udp));

  char *payload = (char *)(udp + 1);
  if(copyin(p->pagetable, payload, bufaddr, len) < 0){
    kfree(buf);
    printf("send: copyin failed\n");
    return -1;
  }

  if(e1000_transmit(buf, total) < 0){
    kfree(buf);
    return -1;
  }

  return 0;
}

void
ip_rx(char *buf, int len)
{
  // don't delete this printf; make grade depends on it.
  static int seen_ip = 0;
  if(seen_ip == 0)
    printf("ip_rx: received an IP packet\n");
  seen_ip = 1;

  //
  // Your code here.
  //
  
  // 解析以太网头部
  struct eth *eth_hdr = (struct eth *)buf;
  
  // 解析IP头部
  struct ip *ip_hdr = (struct ip *)(eth_hdr + 1);
  
  // 检查是否是UDP协议
  if(ip_hdr->ip_p != IPPROTO_UDP) {
    // 不是UDP，释放缓冲区
    kfree(buf);
    return;
  }
  
  // 解析UDP头部
  struct udp *udp_hdr = (struct udp *)(ip_hdr + 1);
  uint16 dport = ntohs(udp_hdr->dport);
  
  acquire(&netlock);
  
  // 查找绑定的端口
  int port_idx = -1;
  for(int i = 0; i < MAX_PORTS; i++) {
    if(port_table[i].port == dport) {
      port_idx = i;
      break;
    }
  }
  
  if(port_idx < 0) {
    // 端口未绑定，丢弃数据包
    release(&netlock);
    kfree(buf);
    return;
  }
  
  struct pkt_queue *q = &port_table[port_idx].queue;
  
  // 检查队列是否已满
  if(q->count >= MAX_QUEUE_SIZE) {
    // 队列已满，丢弃数据包
    release(&netlock);
    kfree(buf);
    return;
  }
  
  // 将数据包加入队列
  q->packets[q->tail] = buf;
  q->lengths[q->tail] = len;
  q->tail = (q->tail + 1) % MAX_QUEUE_SIZE;
  q->count++;
  
  // 唤醒等待该端口数据包的进程
  wakeup(q);
  
  release(&netlock);
}

//
// send an ARP reply packet to tell qemu to map
// xv6's ip address to its ethernet address.
// this is the bare minimum needed to persuade
// qemu to send IP packets to xv6; the real ARP
// protocol is more complex.
//
void
arp_rx(char *inbuf)
{
  static int seen_arp = 0;

  if(seen_arp){
    kfree(inbuf);
    return;
  }
  printf("arp_rx: received an ARP packet\n");
  seen_arp = 1;

  struct eth *ineth = (struct eth *) inbuf;
  struct arp *inarp = (struct arp *) (ineth + 1);

  char *buf = kalloc();
  if(buf == 0)
    panic("send_arp_reply");
  
  struct eth *eth = (struct eth *) buf;
  memmove(eth->dhost, ineth->shost, ETHADDR_LEN); // ethernet destination = query source
  memmove(eth->shost, local_mac, ETHADDR_LEN); // ethernet source = xv6's ethernet address
  eth->type = htons(ETHTYPE_ARP);

  struct arp *arp = (struct arp *)(eth + 1);
  arp->hrd = htons(ARP_HRD_ETHER);
  arp->pro = htons(ETHTYPE_IP);
  arp->hln = ETHADDR_LEN;
  arp->pln = sizeof(uint32);
  arp->op = htons(ARP_OP_REPLY);

  memmove(arp->sha, local_mac, ETHADDR_LEN);
  arp->sip = htonl(local_ip);
  memmove(arp->tha, ineth->shost, ETHADDR_LEN);
  arp->tip = inarp->sip;

  if(e1000_transmit(buf, sizeof(*eth) + sizeof(*arp)) < 0){
    kfree(buf);
  }

  kfree(inbuf);
}

void
net_rx(char *buf, int len)
{
  struct eth *eth = (struct eth *) buf;

  if(len >= sizeof(struct eth) + sizeof(struct arp) &&
     ntohs(eth->type) == ETHTYPE_ARP){
    arp_rx(buf);
  } else if(len >= sizeof(struct eth) + sizeof(struct ip) &&
     ntohs(eth->type) == ETHTYPE_IP){
    ip_rx(buf, len);
  } else {
    kfree(buf);
  }
}
