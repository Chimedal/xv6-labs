#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#include "e1000_dev.h"

#define TX_RING_SIZE 16
static struct tx_desc tx_ring[TX_RING_SIZE] __attribute__((aligned(16)));
static char *tx_bufs[TX_RING_SIZE];

#define RX_RING_SIZE 16
static struct rx_desc rx_ring[RX_RING_SIZE] __attribute__((aligned(16)));
static char *rx_bufs[RX_RING_SIZE];

// remember where the e1000's registers live.
static volatile uint32 *regs;

struct spinlock e1000_lock;

// called by pci_init().
// xregs is the memory address at which the
// e1000's registers are mapped.
void
e1000_init(uint32 *xregs)
{
  int i;

  initlock(&e1000_lock, "e1000");

  regs = xregs;

  // Reset the device
  regs[E1000_IMS] = 0; // disable interrupts
  regs[E1000_CTL] |= E1000_CTL_RST;
  regs[E1000_IMS] = 0; // redisable interrupts
  __sync_synchronize();

  // [E1000 14.5] Transmit initialization
  memset(tx_ring, 0, sizeof(tx_ring));
  for (i = 0; i < TX_RING_SIZE; i++) {
    tx_ring[i].status = E1000_TXD_STAT_DD;
    tx_bufs[i] = 0;
  }
  regs[E1000_TDBAL] = (uint64) tx_ring;
  if(sizeof(tx_ring) % 128 != 0)
    panic("e1000");
  regs[E1000_TDLEN] = sizeof(tx_ring);
  regs[E1000_TDH] = regs[E1000_TDT] = 0;
  
  // [E1000 14.4] Receive initialization
  memset(rx_ring, 0, sizeof(rx_ring));
  for (i = 0; i < RX_RING_SIZE; i++) {
    rx_bufs[i] = kalloc();
    if (!rx_bufs[i])
      panic("e1000");
    rx_ring[i].addr = (uint64) rx_bufs[i];
  }
  regs[E1000_RDBAL] = (uint64) rx_ring;
  if(sizeof(rx_ring) % 128 != 0)
    panic("e1000");
  regs[E1000_RDH] = 0;
  regs[E1000_RDT] = RX_RING_SIZE - 1;
  regs[E1000_RDLEN] = sizeof(rx_ring);

  // filter by qemu's MAC address, 52:54:00:12:34:56
  regs[E1000_RA] = 0x12005452;
  regs[E1000_RA+1] = 0x5634 | (1<<31);
  // multicast table
  for (int i = 0; i < 4096/32; i++)
    regs[E1000_MTA + i] = 0;

  // transmitter control bits.
  regs[E1000_TCTL] = E1000_TCTL_EN |  // enable
    E1000_TCTL_PSP |                  // pad short packets
    (0x10 << E1000_TCTL_CT_SHIFT) |   // collision stuff
    (0x40 << E1000_TCTL_COLD_SHIFT);
  regs[E1000_TIPG] = 10 | (8<<10) | (6<<20); // inter-pkt gap

  // receiver control bits.
  regs[E1000_RCTL] = E1000_RCTL_EN | // enable receiver
    E1000_RCTL_BAM |                 // enable broadcast
    E1000_RCTL_SZ_2048 |             // 2048-byte rx buffers
    E1000_RCTL_SECRC;                // strip CRC
  
  // ask e1000 for receive interrupts.
  regs[E1000_RDTR] = 0; // interrupt after every received packet (no timer)
  regs[E1000_RADV] = 0; // interrupt after every packet (no timer)
  regs[E1000_IMS] = (1 << 7); // RXDW -- Receiver Descriptor Write Back
}

int
e1000_transmit(char *buf, int len)
{
  //
  // Your code here.
  //
  // buf contains an ethernet frame; program it into
  // the TX descriptor ring so that the e1000 sends it. Stash
  // a pointer so that it can be freed after send completes.
  //

  acquire(&e1000_lock);
  
  // 第一步：获取E1000_TDT寄存器的值，这是下一个要发送的描述符的索引
  uint32 tdt = regs[E1000_TDT];
  
  // 第二步：检查发送环是否溢出
  // 如果E1000_TXD_STAT_DD标志位没有设置，说明网卡还没有完成对该描述符的发送
  if((tx_ring[tdt].status & E1000_TXD_STAT_DD) == 0) {
    // 发送环已满，返回错误
    release(&e1000_lock);
    return -1;
  }
  
  // 第三步：如果该描述符之前有缓冲区，释放它
  if(tx_bufs[tdt] != 0) {
    kfree(tx_bufs[tdt]);
    tx_bufs[tdt] = 0;
  }
  
  // 第四步：填充描述符
  // 设置数据包的物理地址
  tx_ring[tdt].addr = (uint64)buf;
  // 设置数据包的长度
  tx_ring[tdt].length = len;
  // 设置命令标志：EOP（End of Packet）和 RS（Report Status）
  tx_ring[tdt].cmd = E1000_TXD_CMD_EOP | E1000_TXD_CMD_RS;
  // 清除status字段，让网卡在发送完成后设置DD位
  tx_ring[tdt].status = 0;
  // 保存缓冲区指针，以便稍后释放
  tx_bufs[tdt] = buf;
  
  // 第五步：更新发送环的尾指针（通知网卡有新的数据包要发送）
  regs[E1000_TDT] = (tdt + 1) % TX_RING_SIZE;
  
  release(&e1000_lock);
  return 0;
}

static void
e1000_recv(void)
{
  //
  // Your code here.
  //
  // Check for packets that have arrived from the e1000
  // Create and deliver a buf for each packet (using net_rx()).
  //

  // 循环处理所有已接收的数据包
  // E1000可能一次中断接收了多个数据包
  while(1) {
    // 第一步：获取下一个待处理的接收描述符索引
    // RDT指向的是最后一个已处理的描述符，所以下一个是 (RDT + 1) % RX_RING_SIZE
    uint32 rdt = regs[E1000_RDT];
    uint32 next_idx = (rdt + 1) % RX_RING_SIZE;
    
    // 第二步：检查该描述符是否有新的数据包
    // 如果E1000_RXD_STAT_DD标志位没有设置，说明没有新数据包
    if((rx_ring[next_idx].status & E1000_RXD_STAT_DD) == 0) {
      // 没有更多的数据包需要处理
      break;
    }
    
    // 第三步：从描述符中提取数据包信息
    // 更新缓冲区的长度为实际接收的数据长度
    char *buf = rx_bufs[next_idx];
    uint16 len = rx_ring[next_idx].length;
    
    // 第四步：将数据包传递给网络协议栈
    net_rx(buf, len);
    
    // 第五步：分配新的缓冲区替换刚才使用的
    char *new_buf = kalloc();
    if(new_buf == 0) {
      panic("e1000_recv: kalloc failed");
    }
    rx_bufs[next_idx] = new_buf;
    rx_ring[next_idx].addr = (uint64)new_buf;
    
    // 清除描述符的状态位，准备接收新的数据包
    rx_ring[next_idx].status = 0;
    
    // 第六步：更新E1000_RDT寄存器，通知网卡该描述符已被处理
    regs[E1000_RDT] = next_idx;
  }
}

void
e1000_intr(void)
{
  // tell the e1000 we've seen this interrupt;
  // without this the e1000 won't raise any
  // further interrupts.
  regs[E1000_ICR] = 0xffffffff;

  e1000_recv();
}
