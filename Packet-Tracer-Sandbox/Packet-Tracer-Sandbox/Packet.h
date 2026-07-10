#pragma once
#include "Protocol.h"
#include "P_ipv4.h"
#include "P_tcp.h"
#include "P_udp.h"
#include "P_ethernet2.h"
#include "P_arp.h"
#include <vector>
#include <memory>
#include "pcap.h"
#include <iostream>
class Packet
{
private:
	std::vector<std::unique_ptr<Protocol>> _protocols;
	std::vector<u_char> _pktDataBuffer;
	const u_char* _payloadData;
	uint32_t _payloadLen;
public:
	Packet(u_char* pkt_data, int link_type, uint32_t len);
	~Packet() = default;
	void print() const;
	void printDesc() ;
 };