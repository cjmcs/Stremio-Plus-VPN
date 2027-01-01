#pragma once

#include "../http.h"

#include <functional>
#include <string>

namespace usenet {

struct Server {
	std::string host, user, pass;
	int port = 119;
	bool tls = false;
	int connections = 4;
};

// Stremio's nntp[s]://user:pass@host:port/connections format.
bool parse_server(const std::string& url, Server* out);

enum class Nntp { Ok, NotFound, Refused, Busy, Failed, Stopped };

class Connection {
public:
	Connection(const Server& server, const HttpRouting& routing, std::function<bool()> stop);
	~Connection();
	Connection(const Connection&) = delete;
	Connection& operator=(const Connection&) = delete;

	Nntp open();
	void close();
	bool is_open() const { return curl_ != nullptr; }
	Nntp exists(const std::string& id);
	// Returns the wire body without the terminating dot line. The decoder
	// handles NNTP dot-stuffing.
	Nntp body(const std::string& id, std::string* out);
	const std::string& error() const { return error_; }

private:
	Nntp send(const std::string& line);
	Nntp receive(double deadline);
	Nntp reply(int& code, std::string& text);
	Nntp command(const std::string& line, int& code, std::string& text);
	Nntp fail(const char* why, Nntp outcome = Nntp::Failed);
	Nntp interrupted();
	bool stopping() const;

	Server server_;
	HttpRouting routing_;
	std::function<bool()> stop_;
	void* curl_ = nullptr;
	std::string in_, error_;
};

}  // namespace usenet
