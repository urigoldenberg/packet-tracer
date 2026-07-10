#pragma once
#include "Protocol.h"
#include <iostream>

class P_unknown : public Protocol
{
public:
	P_unknown();
	~P_unknown();

	size_t getHeaderLength() const override;
	void print() const override;
	std::string getProtocolString() const override;

};
