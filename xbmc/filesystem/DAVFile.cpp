/*
 *  Copyright (C) 2005-2018 Team Kodi
 *  This file is part of Kodi - https://kodi.tv
 *
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  See LICENSES/README.md for more information.
 */

#include "DAVFile.h"

#include "DAVCommon.h"
#include "DllLibCurl.h"
#include "URL.h"
#include "utils/RegExp.h"
#include "utils/StringUtils.h"
#include "utils/XBMCTinyXML2.h"
#include "utils/log.h"

#include <cerrno>

using namespace XFILE;
using namespace XCURL;

namespace
{
int EffectivePort(const CURL& url)
{
  if (url.HasPort())
    return url.GetPort();
  if (url.IsProtocol("https"))
    return 443;
  if (url.IsProtocol("http"))
    return 80;
  return 0;
}

bool HasSameOrigin(const CURL& lhs, const CURL& rhs)
{
  return StringUtils::EqualsNoCase(lhs.GetProtocol(), rhs.GetProtocol()) &&
         StringUtils::EqualsNoCase(lhs.GetHostName(), rhs.GetHostName()) &&
         EffectivePort(lhs) == EffectivePort(rhs);
}
} // namespace

CDAVFile::CDAVFile(void)
  : CCurlFile()
{
}

CDAVFile::~CDAVFile(void) = default;

bool CDAVFile::Execute(const CURL& url)
{
  CURL url2(url);
  ParseAndCorrectUrl(url2);

  CLog::Log(LOGDEBUG, "CDAVFile::Execute({}) {}", fmt::ptr(this), m_url);

  assert(!(!m_state->m_easyHandle ^ !m_state->m_multiHandle));
  if( m_state->m_easyHandle == NULL )
    g_curlInterface.easy_acquire(url2.GetProtocol().c_str(),
                                url2.GetHostName().c_str(),
                                &m_state->m_easyHandle,
                                &m_state->m_multiHandle);

  auto connectRequest = [&]() {
    // setup common curl options
    SetCommonOptions(m_state);
    SetRequestHeaders(m_state);
    return m_state->Connect(m_bufferSize);
  };

  m_lastResponseCode = connectRequest();

  for (int attempt = 0; attempt < m_redirectlimit; ++attempt)
  {
    std::string redirectedUrl;
    if (TryResolveRedirectedAuthUrl(m_lastResponseCode, redirectedUrl))
    {
      RewriteDestinationForRedirect(m_url, redirectedUrl);
      m_state->Disconnect();
      m_state->m_bFirstLoop = true;
      m_url = redirectedUrl;
      m_lastResponseCode = connectRequest();
      continue;
    }

    // 307 重定向改变了协议/主机/端口时，重写同源的 MOVE Destination 请求头再重试
    if (m_lastResponseCode >= 400 && m_state->m_redirected307)
    {
      const std::string efurl = GetInfoString(CURLINFO_EFFECTIVE_URL);
      if (!efurl.empty() && efurl != m_url && RewriteDestinationForRedirect(m_url, efurl))
      {
        m_state->Disconnect();
        m_state->m_bFirstLoop = true;
        m_url = efurl;
        m_lastResponseCode = connectRequest();
        continue;
      }
    }

    break;
  }

  // Code 0: no response arrived (server unreachable or connection dropped).
  if (m_lastResponseCode <= 0 || m_lastResponseCode >= 400)
    return false;

  char* efurl;
  if (CURLE_OK == g_curlInterface.easy_getinfo(m_state->m_easyHandle, CURLINFO_EFFECTIVE_URL,&efurl) && efurl)
    m_url = efurl;

  if (m_lastResponseCode == 207)
  {
    std::string strResponse;
    ReadData(strResponse);

    CXBMCTinyXML2 davResponse;
    davResponse.Parse(strResponse);

    if (!davResponse.Parse(strResponse))
    {
      CLog::Log(LOGERROR, "CDAVFile::Execute - Unable to process dav response ({})",
                CURL(m_url).GetRedacted());
      Close();
      return false;
    }

    // Iterate over all responses
    for (auto* child = davResponse.RootElement()->FirstChild(); child; child = child->NextSibling())
    {
      if (CDAVCommon::ValueWithoutNamespace(child, "response"))
      {
        std::string sRetCode = CDAVCommon::GetStatusTag(child->ToElement());
        CRegExp rxCode;
        rxCode.RegComp("HTTP/.+\\s(\\d+)\\s.*");
        if (rxCode.RegFind(sRetCode) >= 0)
        {
          if (rxCode.GetSubCount())
          {
            m_lastResponseCode = atoi(rxCode.GetMatch(1).c_str());
            if (m_lastResponseCode < 0 || m_lastResponseCode >= 400)
              return false;
          }
        }

      }
    }
  }

  return true;
}

int CDAVFile::Stat(const CURL& url, struct __stat64* buffer)
{
  if (m_opened)
    return CCurlFile::Stat(url, buffer);

  // A HEAD request carries no usable modification time for WebDAV collections,
  // so request the resource's own properties with a Depth:0 PROPFIND instead.
  CDAVFile dav;
  dav.SetCustomRequest("PROPFIND");
  dav.SetMimeType("text/xml; charset=\"utf-8\"");
  dav.SetRequestHeader("depth", 0);
  // A missing resource is a normal Stat() outcome; don't log it as an error
  dav.m_failOnError = false;
  dav.SetPostData("<?xml version=\"1.0\" encoding=\"utf-8\" ?>"
                  " <D:propfind xmlns:D=\"DAV:\">"
                  "   <D:prop>"
                  "     <D:resourcetype/>"
                  "     <D:getcontentlength/>"
                  "     <D:getlastmodified/>"
                  "    </D:prop>"
                  "  </D:propfind>");

  if (dav.Open(url))
  {
    if (dav.m_httpresponse == 404 || dav.m_httpresponse == 410)
    {
      dav.Close();
      errno = ENOENT;
      return -1;
    }

    std::string strResponse;
    dav.ReadData(strResponse);
    dav.Close();

    CXBMCTinyXML2 davResponse;
    if (davResponse.Parse(strResponse) && davResponse.RootElement())
    {
      for (auto* child = davResponse.RootElement()->FirstChild(); child;
           child = child->NextSibling())
      {
        struct __stat64 st;
        if (CDAVCommon::ValueWithoutNamespace(child, "response") &&
            CDAVCommon::ParseDavStatResponse(child, st))
        {
          if (buffer)
            *buffer = st;
          return 0;
        }
      }
    }
  }

  return CCurlFile::Stat(url, buffer);
}

bool CDAVFile::Delete(const CURL& url)
{
  if (m_opened)
    return false;

  CDAVFile dav;
  std::string strRequest = "DELETE";

  dav.SetCustomRequest(strRequest);

  CLog::Log(LOGDEBUG, "CDAVFile::Delete - Execute DELETE ({})", url.GetRedacted());
  if (!dav.Execute(url))
  {
    CLog::Log(LOGERROR, "CDAVFile::Delete - Unable to delete dav resource ({})", url.GetRedacted());
    return false;
  }

  dav.Close();

  return true;
}

bool CDAVFile::Rename(const CURL& url, const CURL& urlnew)
{
  if (m_opened)
    return false;

  CDAVFile dav;

  CURL url2(urlnew);
  std::string strProtocol = url2.GetTranslatedProtocol();
  url2.SetProtocol(strProtocol);

  std::string strRequest = "MOVE";
  dav.SetCustomRequest(strRequest);
  dav.SetRequestHeader("Destination", url2.GetWithoutUserDetails());

  CLog::Log(LOGDEBUG, "CDAVFile::Rename - Execute MOVE ({} -> {})", url.GetRedacted(),
            url2.GetRedacted());
  if (!dav.Execute(url))
  {
    CLog::Log(LOGERROR, "CDAVFile::Rename - Unable to rename dav resource ({} -> {})",
              url.GetRedacted(), url2.GetRedacted());
    return false;
  }

  dav.Close();

  return true;
}

bool CDAVFile::RewriteDestinationForRedirect(const std::string& oldUrlStr,
                                             const std::string& newUrlStr)
{
  for (auto& [header, value] : m_requestheaders)
  {
    if (!StringUtils::EqualsNoCase(header, "destination") || value.empty())
      continue;

    const CURL oldUrl(oldUrlStr);
    const CURL newUrl(newUrlStr);
    CURL destUrl(value);
    if (!HasSameOrigin(destUrl, oldUrl) || HasSameOrigin(oldUrl, newUrl))
      return false;

    destUrl.SetProtocol(newUrl.GetProtocol());
    destUrl.SetHostName(newUrl.GetHostName());
    destUrl.SetPort(newUrl.GetPort());
    value = destUrl.GetWithoutUserDetails();
    return true;
  }

  return false;
}
