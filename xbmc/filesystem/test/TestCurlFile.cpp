/*
 *  Copyright (C) 2026 Team Kodi
 *  This file is part of Kodi - https://kodi.tv
 *
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  See LICENSES/README.md for more information.
 */

#include "FileItemList.h"
#include "URL.h"
#include "filesystem/CurlFile.h"
#include "filesystem/DAVDirectory.h"
#include "filesystem/DAVFile.h"
#include "platform/Environment.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "PlatformDefs.h"

using namespace std::chrono_literals;

namespace
{
// A delayed body can go to a connection the client has closed
#if defined(MSG_NOSIGNAL)
constexpr int SEND_FLAGS = MSG_NOSIGNAL;
#else
constexpr int SEND_FLAGS = 0;
#endif

// Restores process-wide proxy variables after a test
class CScopedEnvironment
{
public:
  ~CScopedEnvironment()
  {
    for (auto it = m_backup.rbegin(); it != m_backup.rend(); ++it)
    {
      if (it->isSet)
        CEnvironment::setenv(it->name, it->value);
      else
        CEnvironment::unsetenv(it->name);
    }
  }

  void Set(const std::string& name, const std::string& value)
  {
    const auto existing = std::find_if(m_backup.begin(), m_backup.end(),
                                       [&](const Backup& backup) { return backup.name == name; });
    if (existing == m_backup.end())
    {
      const char* oldValue = std::getenv(name.c_str());
      m_backup.push_back({name, oldValue != nullptr, oldValue != nullptr ? oldValue : ""});
    }
    CEnvironment::setenv(name, value);
  }

private:
  struct Backup
  {
    std::string name;
    bool isSet;
    std::string value;
  };

  std::vector<Backup> m_backup;
};

//! Keep-alive HTTP/1.1 server on loopback that counts connections and records requests
class CProbeServer
{
public:
  ~CProbeServer() { Stop(); }

  bool Start()
  {
    m_listener = socket(AF_INET, SOCK_STREAM, 0);
    if (m_listener == INVALID_SOCKET)
      return false;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    if (bind(m_listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
        getsockname(m_listener, reinterpret_cast<sockaddr*>(&address), &length) != 0 ||
        listen(m_listener, 10) != 0)
      return false;
    m_port = ntohs(address.sin_port);
    m_acceptThread = std::thread([this] { AcceptLoop(); });
    return true;
  }

  void Stop()
  {
    m_stop = true;
    if (m_acceptThread.joinable())
      m_acceptThread.join();
    for (auto& thread : m_clientThreads)
      thread.join();
    m_clientThreads.clear();
    if (m_listener != INVALID_SOCKET)
      closesocket(m_listener);
    m_listener = INVALID_SOCKET;
  }

  std::string Url(const std::string& path, const std::string& protocol = "http") const
  {
    return protocol + "://127.0.0.1:" + std::to_string(m_port) + path;
  }

  int Port() const { return m_port; }
  int Connections() const { return m_connections; }

  std::vector<std::string> Requests() const
  {
    std::unique_lock lock(m_mutex);
    return m_requests;
  }

  void SetRedirectTarget(int statusCode, std::string baseUrl)
  {
    std::unique_lock lock(m_mutex);
    m_redirectStatus = statusCode;
    m_redirectBaseUrl = std::move(baseUrl);
  }

private:
  static bool WaitReadable(SOCKET socket)
  {
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(socket, &readable);
    timeval wait = {0, 50000};
    return select(static_cast<int>(socket) + 1, &readable, nullptr, nullptr, &wait) == 1;
  }

  static void Send(SOCKET client, const std::string& data)
  {
    size_t sentTotal = 0;
    while (sentTotal < data.size())
    {
      const int sent = send(client, data.data() + sentTotal,
                            static_cast<int>(data.size() - sentTotal), SEND_FLAGS);
      if (sent <= 0)
        break;
      sentTotal += static_cast<size_t>(sent);
    }
  }

  void AcceptLoop()
  {
    while (!m_stop)
    {
      if (!WaitReadable(m_listener))
        continue;
      const SOCKET client = accept(m_listener, nullptr, nullptr);
      if (client == INVALID_SOCKET)
        continue;
#if defined(SO_NOSIGPIPE)
      const int on = 1;
      setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
      ++m_connections;
      m_clientThreads.emplace_back([this, client] { Serve(client); });
    }
  }

  void Serve(SOCKET client)
  {
    std::string received;
    while (!m_stop)
    {
      const size_t end = received.find("\r\n\r\n");
      if (end == std::string::npos)
      {
        if (!WaitReadable(client))
          continue;
        char buffer[4096];
        const int read = recv(client, buffer, sizeof(buffer), 0);
        if (read <= 0)
          break;
        received.append(buffer, read);
        continue;
      }
      const std::string headerBlock = received.substr(0, end);
      const std::string requestLine = headerBlock.substr(0, headerBlock.find("\r\n"));
      const bool authorized = headerBlock.find("Authorization:") != std::string::npos;

      size_t contentLength = 0;
      const size_t clPos = headerBlock.find("Content-Length:");
      if (clPos != std::string::npos)
        contentLength = static_cast<size_t>(std::strtoull(headerBlock.c_str() + clPos + 15, nullptr, 10));

      std::string destination;
      const size_t destPos = headerBlock.find("Destination:");
      if (destPos != std::string::npos)
      {
        const size_t lineEnd = headerBlock.find("\r\n", destPos);
        destination = headerBlock.substr(destPos + 12,
                                         lineEnd == std::string::npos ? std::string::npos : lineEnd - destPos - 12);
        while (!destination.empty() && destination.front() == ' ')
          destination.erase(destination.begin());
      }

      std::string rangeHeader;
      const size_t rangePos = headerBlock.find("Range:");
      if (rangePos != std::string::npos)
      {
        const size_t lineEnd = headerBlock.find("\r\n", rangePos);
        rangeHeader = headerBlock.substr(rangePos + 6,
                                         lineEnd == std::string::npos ? std::string::npos : lineEnd - rangePos - 6);
        while (!rangeHeader.empty() && rangeHeader.front() == ' ')
          rangeHeader.erase(rangeHeader.begin());
      }

      received.erase(0, end + 4);
      while (received.size() < contentLength && !m_stop)
      {
        if (!WaitReadable(client))
          continue;
        char buffer[4096];
        const int read = recv(client, buffer, sizeof(buffer), 0);
        if (read <= 0)
          break;
        received.append(buffer, read);
      }
      if (received.size() >= contentLength)
        received.erase(0, contentLength);

      const size_t methodEnd = requestLine.find(' ');
      const std::string method = requestLine.substr(0, methodEnd);
      std::string target =
          requestLine.substr(methodEnd + 1, requestLine.find(' ', methodEnd + 1) - methodEnd - 1);
      const std::string ftpPrefix = "ftp://ftp.invalid";
      if (target.compare(0, ftpPrefix.size(), ftpPrefix) == 0)
        target.erase(0, ftpPrefix.size());
      {
        std::unique_lock lock(m_mutex);
        m_requests.push_back(method + " " + target);
      }
      Respond(client, method, target, authorized, destination, rangeHeader);
    }
    closesocket(client);
  }

  void Respond(SOCKET client,
               const std::string& method,
               const std::string& target,
               bool authorized,
               const std::string& destination,
               const std::string& rangeHeader) const
  {
    int redirectStatus = 0;
    std::string redirectBaseUrl;
    {
      std::unique_lock lock(m_mutex);
      redirectStatus = m_redirectStatus;
      redirectBaseUrl = m_redirectBaseUrl;
    }

    if (redirectStatus != 0 && !redirectBaseUrl.empty())
    {
      const std::string reason = (redirectStatus == 307) ? "Temporary Redirect" : "Found";
      const std::string location = redirectBaseUrl + target;
      Send(client, "HTTP/1.1 " + std::to_string(redirectStatus) + " " + reason +
                       "\r\nLocation: " + location + "\r\nContent-Length: 0\r\n\r\n");
      return;
    }

    std::string status = "404 Not Found";
    std::string headers;
    std::string body = "missing";
    if (target == "/file")
    {
      status = "200 OK";
      body = "data";
    }
    else if (target == "/nohead" && method == "HEAD")
    {
      status = "405 Method Not Allowed";
      body.clear();
    }
    else if (target == "/nohead")
    {
      status = "206 Partial Content";
      headers = "Content-Range: bytes 0-1/4\r\n";
      body = "da";
    }
    else if (target == "/noheadstat" && method == "HEAD")
    {
      status = "405 Method Not Allowed";
      body.clear();
    }
    else if (target == "/noheadstat")
    {
      status = "200 OK";
      body = "data";
    }
    else if (target == "/broken")
    {
      status = "500 Internal Server Error";
      body = "error";
    }
    else if (target == "/authonly" && !authorized)
    {
      status = "401 Unauthorized";
      headers = "WWW-Authenticate: Basic realm=\"test\"\r\n";
      body = "denied";
    }
    else if (target == "/authonly" && method == "HEAD")
    {
      status = "405 Method Not Allowed";
      body.clear();
    }
    else if (target == "/authonly")
    {
      status = "200 OK";
      body = "data";
    }
    else if (target == "/authfile" && !authorized)
    {
      status = "401 Unauthorized";
      headers = "WWW-Authenticate: Basic realm=\"test\"\r\n";
      body = "denied";
    }
    else if (target == "/authfile")
    {
      const std::string fullData = "0123456789abcdef";
      size_t start = 0;
      if (rangeHeader.rfind("bytes=", 0) == 0)
        start = static_cast<size_t>(std::strtoull(rangeHeader.c_str() + 6, nullptr, 10));
      if (start > 0 && start < fullData.size())
      {
        status = "206 Partial Content";
        body = fullData.substr(start);
        headers = "Accept-Ranges: bytes\r\nContent-Range: bytes " + std::to_string(start) + "-" +
                  std::to_string(fullData.size() - 1) + "/" + std::to_string(fullData.size()) +
                  "\r\n";
      }
      else
      {
        status = "200 OK";
        headers = "Accept-Ranges: bytes\r\n";
        body = fullData;
      }
    }
    else if (target == "/largeauthfile" && !authorized)
    {
      status = "401 Unauthorized";
      headers = "WWW-Authenticate: Basic realm=\"test\"\r\n";
      body = "denied";
    }
    else if (target == "/largeauthfile")
    {
      constexpr size_t totalSize = 65536;
      size_t start = 0;
      if (rangeHeader.rfind("bytes=", 0) == 0)
        start = static_cast<size_t>(std::strtoull(rangeHeader.c_str() + 6, nullptr, 10));
      if (start >= totalSize)
      {
        status = "416 Range Not Satisfiable";
        body.clear();
      }
      else
      {
        body.resize(totalSize - start);
        for (size_t i = 0; i < body.size(); ++i)
          body[i] = static_cast<char>('a' + ((start + i) % 26));
        if (start > 0)
        {
          status = "206 Partial Content";
          headers = "Accept-Ranges: bytes\r\nContent-Range: bytes " + std::to_string(start) + "-" +
                    std::to_string(totalSize - 1) + "/" + std::to_string(totalSize) + "\r\n";
        }
        else
        {
          status = "200 OK";
          headers = "Accept-Ranges: bytes\r\n";
        }
      }
    }
    else if (target == "/dav/" && !authorized)
    {
      status = "401 Unauthorized";
      headers = "WWW-Authenticate: Basic realm=\"test\"\r\n";
      body = "denied";
    }
    else if (target == "/dav/" && method == "PROPFIND")
    {
      status = "207 Multi-Status";
      headers = "Content-Type: text/xml; charset=\"utf-8\"\r\n";
      body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
             "<D:multistatus xmlns:D=\"DAV:\">"
             "<D:response><D:href>/dav/</D:href>"
             "<D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>"
             "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
             "<D:response><D:href>/dav/movie.mkv</D:href>"
             "<D:propstat><D:prop><D:getcontentlength>4</D:getcontentlength></D:prop>"
             "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
             "</D:multistatus>";
    }
    else if (target == "/dav/old.mkv" && !authorized)
    {
      status = "401 Unauthorized";
      headers = "WWW-Authenticate: Basic realm=\"test\"\r\n";
      body = "denied";
    }
    else if (target == "/dav/old.mkv" && method == "MOVE")
    {
      const std::string expectedDest =
          "http://127.0.0.1:" + std::to_string(m_port) + "/dav/new.mkv";
      if (destination == expectedDest)
      {
        status = "201 Created";
        body.clear();
      }
      else
      {
        status = "502 Bad Gateway";
        body = "destination mismatch";
      }
    }
    else if (target == "/private")
    {
      status = "401 Unauthorized";
      headers = "WWW-Authenticate: Basic realm=\"test\"\r\n";
      body = "denied";
    }

    Send(client, "HTTP/1.1 " + status + "\r\n" + headers +
                     "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n");
    if (method == "HEAD")
      return;
    // Some servers write an error body separately from its headers
    if (status == "404 Not Found")
      std::this_thread::sleep_for(100ms);
    Send(client, body);
  }

  SOCKET m_listener{INVALID_SOCKET};
  int m_port{0};
  int m_redirectStatus{0};
  std::string m_redirectBaseUrl;
  std::atomic<bool> m_stop{false};
  std::atomic<int> m_connections{0};
  std::thread m_acceptThread;
  std::vector<std::thread> m_clientThreads;
  mutable std::mutex m_mutex;
  std::vector<std::string> m_requests;
};

class TestCurlFile : public testing::Test
{
protected:
  void SetUp() override
  {
#if defined(TARGET_WINDOWS)
    WSADATA wsaData;
    ASSERT_EQ(0, WSAStartup(MAKEWORD(2, 2), &wsaData));
#endif
    m_environment.Set("no_proxy", "127.0.0.1,localhost");
    m_environment.Set("NO_PROXY", "127.0.0.1,localhost");
    ASSERT_TRUE(m_server.Start());
  }

  void TearDown() override
  {
    m_server.Stop();
#if defined(TARGET_WINDOWS)
    WSACleanup();
#endif
  }

  bool Exists(const std::string& url) { return XFILE::CCurlFile().Exists(CURL(url)); }

  int Stat(const std::string& url, struct __stat64& buffer)
  {
    XFILE::CCurlFile file;
    const int result = file.Stat(CURL(url), &buffer);
    m_statErrno = errno;
    return result;
  }

  CProbeServer m_server;
  CScopedEnvironment m_environment;
  int m_statErrno{0};
};
} // namespace

TEST_F(TestCurlFile, MissingFileProbesKeepConnection)
{
  struct __stat64 buffer{};
  EXPECT_FALSE(Exists(m_server.Url("/missing1")));
  EXPECT_FALSE(Exists(m_server.Url("/missing2")));
  EXPECT_EQ(-1, Stat(m_server.Url("/missing3"), buffer));
  EXPECT_EQ(ENOENT, m_statErrno);
  EXPECT_EQ(1, m_server.Connections());
}

TEST_F(TestCurlFile, ExistingFileIsFound)
{
  struct __stat64 buffer{};
  EXPECT_TRUE(Exists(m_server.Url("/file")));
  EXPECT_EQ(0, Stat(m_server.Url("/file"), buffer));
  EXPECT_EQ(4, buffer.st_size);
}

TEST_F(TestCurlFile, HeadNotAllowedRetriesWithGet)
{
  EXPECT_TRUE(Exists(m_server.Url("/nohead")));
  EXPECT_EQ((std::vector<std::string>{"HEAD /nohead", "GET /nohead"}), m_server.Requests());
}

TEST_F(TestCurlFile, ErrorStatusIsNotFound)
{
  struct __stat64 buffer{};
  EXPECT_FALSE(Exists(m_server.Url("/broken")));
  EXPECT_EQ(-1, Stat(m_server.Url("/broken"), buffer));
  const std::string wrongCredentials =
      "http://user:wrong@127.0.0.1:" + std::to_string(m_server.Port()) + "/private";
  EXPECT_FALSE(Exists(wrongCredentials));
  EXPECT_EQ(-1, Stat(wrongCredentials, buffer));
}

TEST_F(TestCurlFile, MissingDavFolderKeepsNextProbeWorking)
{
  EXPECT_FALSE(XFILE::CDAVDirectory().Exists(CURL(m_server.Url("/missing/", "dav"))));
  EXPECT_TRUE(Exists(m_server.Url("/file")));
}

TEST_F(TestCurlFile, FtpErrorThroughHttpProxyIsNotFound)
{
  m_environment.Set("ftp_proxy", "http://127.0.0.1:" + std::to_string(m_server.Port()));
  m_environment.Set("no_proxy", "");
  m_environment.Set("NO_PROXY", "");
  struct __stat64 buffer{};
  EXPECT_FALSE(Exists("ftp://ftp.invalid/missing"));
  EXPECT_EQ(-1, Stat("ftp://ftp.invalid/missing", buffer));
  EXPECT_EQ((std::vector<std::string>{"HEAD /missing", "HEAD /missing"}), m_server.Requests());
}

TEST_F(TestCurlFile, FtpProxyHeadNotAllowedFallsBackToGet)
{
  m_environment.Set("ftp_proxy", "http://127.0.0.1:" + std::to_string(m_server.Port()));
  m_environment.Set("no_proxy", "");
  m_environment.Set("NO_PROXY", "");
  struct __stat64 buffer{};
  EXPECT_TRUE(Exists("ftp://ftp.invalid/noheadstat"));
  EXPECT_EQ(0, Stat("ftp://ftp.invalid/noheadstat", buffer));
  EXPECT_EQ(4, buffer.st_size);
  EXPECT_EQ((std::vector<std::string>{"HEAD /noheadstat", "GET /noheadstat", "HEAD /noheadstat",
                                      "GET /noheadstat"}),
            m_server.Requests());
}

TEST_F(TestCurlFile, StatAuthenticatesWhenHeadIsRejected)
{
  struct __stat64 buffer{};
  const std::string url =
      "http://user:pass@127.0.0.1:" + std::to_string(m_server.Port()) + "/authonly";
  EXPECT_EQ(0, Stat(url, buffer));
  EXPECT_EQ(4, buffer.st_size);
}

TEST_F(TestCurlFile, Redirect307CrossPortReauthenticates)
{
  CProbeServer redirectServer;
  ASSERT_TRUE(redirectServer.Start());
  redirectServer.SetRedirectTarget(307, "http://127.0.0.1:" + std::to_string(m_server.Port()));

  const std::string authHttpBase =
      "http://user:pass@127.0.0.1:" + std::to_string(redirectServer.Port());
  const std::string authDavBase =
      "dav://user:pass@127.0.0.1:" + std::to_string(redirectServer.Port());

  // CCurlFile::Open 应跟随 307 并在跨端口目标上完成重新认证
  XFILE::CCurlFile file;
  ASSERT_TRUE(file.Open(CURL(authHttpBase + "/authfile")));
  EXPECT_TRUE(file.WasRedirected307());
  std::string content;
  ASSERT_TRUE(file.ReadData(content));
  EXPECT_EQ("0123456789abcdef", content);
  file.Close();

  // CCurlFile::Exists 与 Stat 均应支持跨端口 307 认证
  EXPECT_TRUE(Exists(authHttpBase + "/authfile"));
  struct __stat64 buffer{};
  EXPECT_EQ(0, Stat(authHttpBase + "/authfile", buffer));
  EXPECT_EQ(16, buffer.st_size);

  // WebDAV 目录探测、列表与重命名（MOVE Destination 重写）均应通过 307 工作
  EXPECT_TRUE(XFILE::CDAVDirectory().Exists(CURL(authDavBase + "/dav/")));
  CFileItemList items;
  ASSERT_TRUE(XFILE::CDAVDirectory().GetDirectory(CURL(authDavBase + "/dav/"), items));
  ASSERT_EQ(1, items.Size());
  EXPECT_EQ(authDavBase + "/dav/movie.mkv", items[0]->GetPath());

  EXPECT_TRUE(XFILE::CDAVFile().Rename(CURL(authDavBase + "/dav/old.mkv"),
                                       CURL(authDavBase + "/dav/new.mkv")));
}

TEST_F(TestCurlFile, Redirect302CrossPortDoesNotLeakAuth)
{
  CProbeServer redirectServer;
  ASSERT_TRUE(redirectServer.Start());
  redirectServer.SetRedirectTarget(302, "http://127.0.0.1:" + std::to_string(m_server.Port()));

  const std::string authUrl =
      "http://user:pass@127.0.0.1:" + std::to_string(redirectServer.Port()) + "/authfile";

  XFILE::CCurlFile file;
  EXPECT_FALSE(file.Open(CURL(authUrl)));
  EXPECT_FALSE(Exists(authUrl));
  struct __stat64 buffer{};
  EXPECT_EQ(-1, Stat(authUrl, buffer));
}

TEST_F(TestCurlFile, Redirect307ReconnectFollowsNewRandomPort)
{
  CProbeServer target1;
  CProbeServer target2;
  CProbeServer redirectServer;
  ASSERT_TRUE(target1.Start());
  ASSERT_TRUE(target2.Start());
  ASSERT_TRUE(redirectServer.Start());

  redirectServer.SetRedirectTarget(307, "http://127.0.0.1:" + std::to_string(target1.Port()));

  const std::string authUrl =
      "http://user:pass@127.0.0.1:" + std::to_string(redirectServer.Port()) + "/largeauthfile";

  XFILE::CCurlFile file;
  file.SetBufferSize(4096);
  ASSERT_TRUE(file.Open(CURL(authUrl)));
  EXPECT_EQ(65536, file.GetLength());

  // 模拟第一个随机端口失效并切换到新的随机端口
  target1.Stop();
  redirectServer.SetRedirectTarget(307, "http://127.0.0.1:" + std::to_string(target2.Port()));

  // Seek 超过缓冲需要重连时，应自动回退原始 URL 跟随最新的 307 随机端口
  constexpr int64_t seekPos = 32768;
  ASSERT_EQ(seekPos, file.Seek(seekPos, SEEK_SET));
  EXPECT_GT(target2.Connections(), 0);
  char buf[16]{};
  ASSERT_EQ(16, file.Read(buf, sizeof(buf)));
  for (size_t i = 0; i < sizeof(buf); ++i)
    EXPECT_EQ(static_cast<char>('a' + ((seekPos + i) % 26)), buf[i]);
  file.Close();
}
