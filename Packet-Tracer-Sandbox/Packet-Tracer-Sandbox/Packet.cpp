#include "Packet.h"
#include "P_unknown.h"

Packet::Packet(u_char* pkt_data, int link_type, uint32_t len)
{
	_pktDataBuffer.assign(pkt_data, pkt_data + len);
	u_char* current_ptr = _pktDataBuffer.data();
	uint32_t remaining_len = len;

	if (link_type == 1)
	{
		_protocols.push_back(std::make_unique<P_ethernet2>(current_ptr));
		uint32_t hdr_len = _protocols.back()->getHeaderLength();
		current_ptr += hdr_len;
		remaining_len = remaining_len > hdr_len ? remaining_len - hdr_len : 0;

		if (dynamic_cast<P_ethernet2*>(_protocols[0].get())->getEthertype() == 2048) // IPv4
		{
			_protocols.push_back(std::make_unique<P_ipv4>(current_ptr));
			hdr_len = _protocols.back()->getHeaderLength();
			current_ptr += hdr_len;
			remaining_len = remaining_len > hdr_len ? remaining_len - hdr_len : 0;

			if (dynamic_cast<P_ipv4*>(_protocols[1].get())->getProtocol() == 6) // TCP
			{
				_protocols.push_back(std::make_unique<P_tcp>(current_ptr));
				hdr_len = _protocols.back()->getHeaderLength();
				current_ptr += hdr_len;
				remaining_len = remaining_len > hdr_len ? remaining_len - hdr_len : 0;
			}
			else if (dynamic_cast<P_ipv4*>(_protocols[1].get())->getProtocol() == 17) // UDP
			{
				_protocols.push_back(std::make_unique<P_udp>(current_ptr));
				hdr_len = _protocols.back()->getHeaderLength();
				current_ptr += hdr_len;
				remaining_len = remaining_len > hdr_len ? remaining_len - hdr_len : 0;
			}
			else
			{
				_protocols.push_back(std::make_unique<P_unknown>());
			}
		}
		else if (dynamic_cast<P_ethernet2*>(_protocols[0].get())->getEthertype() == 2054) // ARP (0x0806)
		{
			_protocols.push_back(std::make_unique<P_arp>(current_ptr));
			hdr_len = _protocols.back()->getHeaderLength();
			current_ptr += hdr_len;
			remaining_len = remaining_len > hdr_len ? remaining_len - hdr_len : 0;
		}
		else
		{
			_protocols.push_back(std::make_unique<P_unknown>());
		}
		
	}
	else
	{
		_protocols.push_back(std::make_unique<P_unknown>());
	}

	_payloadData = current_ptr;
	_payloadLen = remaining_len;
}
void Packet::print() const
{
	for (int i = 0; i < _protocols.size(); i++)
	{
		_protocols[i].get()->print();
	}

	std::cout << "===data===" << '\n' << '\n';
	std::cout << "data in HEX:" << '\n';
	for (uint32_t i = 0; i < _payloadLen; i++)
	{
		std::cout << std::hex << static_cast<unsigned int>(*(_payloadData + i)) << " ";
	}

	std::cout<< '\n' << "data in ascii:" << '\n';
	for (uint32_t i = 0; i < _payloadLen; i++)
	{
		unsigned char byte = *(_payloadData + i);
		// chaeck if the byte is printable
		if (std::isprint(byte)) {
			std::cout << static_cast<char>(byte) << " ";
		}
		else {
			std::cout << ". "; // print a dot for non printable bytes
		}
	}
}
void Packet::printDesc() 
{
	std::string s = "unknown";
	int i = 0;
	while (s == "unknown" && i < _protocols.size())
	{
		s = _protocols[_protocols.size() - 1 - i].get()->getProtocolString();
		i++;
	}
	std::cout << s;
}
