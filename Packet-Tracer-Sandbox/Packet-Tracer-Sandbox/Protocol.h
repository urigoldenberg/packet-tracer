#pragma once
#include <iostream>
class Protocol
{
public:
	Protocol();
	virtual ~Protocol();
	virtual size_t getHeaderLength() const = 0;
	virtual void print() const = 0;
	virtual std::string getProtocolString() const = 0;
};