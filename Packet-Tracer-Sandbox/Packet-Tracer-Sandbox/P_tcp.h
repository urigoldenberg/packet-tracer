#pragma once
#include "Protocol.h"
#include <pcap.h>
#include <vector>
#include <iostream>
#pragma pack(push,1)
struct tcp_header
{
	uint16_t srcPort;
	uint16_t dstPort;
	uint32_t seqNum;
	uint32_t ackNum;
	uint16_t len_reserved_flags;
	uint16_t windowSize;
	uint16_t checksum;
	uint16_t urgPtr;
};
#pragma pack(pop)
class P_tcp : public Protocol
{
private:
	tcp_header _header;
	std::vector<uint8_t> _options;
	uint8_t _len;
	uint8_t _reserved;
	uint16_t _flags;

public:
	P_tcp(const u_char* pkt_data);
	~P_tcp();

	size_t getHeaderLength() const override;
	void print() const override;

	uint16_t getSrcPort() const;
	uint16_t getDstPort() const;
	uint16_t getWindowSize() const;
	uint16_t getChecksum() const;
	uint16_t getUrgPtr() const;

	uint32_t getSeqNum() const;
	uint32_t getAckNum() const;

	uint8_t getLen() const;      
	uint8_t getReserved() const;
	uint16_t getFlags() const;

	
	const std::vector<uint8_t>& getOptions() const;

	std::string getFlagsString() const;
	std::string getProtocolString() const override;

};