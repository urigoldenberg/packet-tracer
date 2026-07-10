#pragma once
#include "Protocol.h"
#include <pcap.h>
#include <iostream>

#pragma pack(push,1)
struct udp_header
{
	uint16_t srcPort;
	uint16_t dstPort;
	uint16_t length;
	uint16_t checksum;
};
#pragma pack(pop)

class P_udp : public Protocol
{
private:
	udp_header _header;

public:
	P_udp(const u_char* pkt_data);
	~P_udp();

	size_t getHeaderLength() const override;
	void print() const override;

	uint16_t getSrcPort() const;
	uint16_t getDstPort() const;
	uint16_t getLength() const;
	uint16_t getChecksum() const;

	std::string getProtocolString() const override;
};
