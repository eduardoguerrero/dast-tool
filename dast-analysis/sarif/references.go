package sarif

// vulnReferences maps the PascalCase rule name identifier (produced by titleToIdentifier)
// to a list of authoritative reference URLs for that vulnerability class.
// The first URL is used as helpUri (primary reference); all are included in properties.references.
var vulnReferences = map[string][]string{
	// Injection
	"SQLInjection": {
		"https://portswigger.net/web-security/sql-injection",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
	},
	"BlindSQLInjection": {
		"https://portswigger.net/web-security/sql-injection/blind",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
	},
	"CommandInjection": {
		"https://portswigger.net/web-security/os-command-injection",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
	},
	"RemoteOSCommandInjection": {
		"https://portswigger.net/web-security/os-command-injection",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
	},
	"LDAPInjection": {
		"https://portswigger.net/web-security/sql-injection",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html",
	},
	"XPathInjection": {
		"https://owasp.org/www-community/attacks/XPATH_Injection",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html",
	},
	"XMLExternalEntity": {
		"https://portswigger.net/web-security/xxe",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
	},
	"XXEInjection": {
		"https://portswigger.net/web-security/xxe",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
	},
	"ServerSideTemplateInjection": {
		"https://portswigger.net/web-security/server-side-template-injection",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
	},

	// XSS
	"CrossSiteScriptingReflected": {
		"https://portswigger.net/web-security/cross-site-scripting",
		"https://owasp.org/Top10/2025/A03_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
	},
	"CrossSiteScriptingPersistent": {
		"https://portswigger.net/web-security/cross-site-scripting/stored",
		"https://owasp.org/Top10/2025/A03_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
	},
	"CrossSiteScriptingDOM": {
		"https://portswigger.net/web-security/cross-site-scripting/dom-based",
		"https://owasp.org/Top10/2025/A03_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
	},
	"PersistentCrossSiteScripting": {
		"https://portswigger.net/web-security/cross-site-scripting/stored",
		"https://owasp.org/Top10/2025/A03_2025-Injection/",
		"https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
	},

	// CSRF
	"AbsenceOfAntiCSRFTokens": {
		"https://portswigger.net/web-security/csrf",
		"https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery",
	},
	"CrossSiteRequestForgery": {
		"https://portswigger.net/web-security/csrf",
		"https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
	},

	// Clickjacking / Headers
	"MissingAntiClickjackingHeader": {
		"https://portswigger.net/web-security/clickjacking",
		"https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
	},
	"ContentSecurityPolicyCSPHeaderNotSet": {
		"https://portswigger.net/web-security/cross-site-scripting/content-security-policy",
		"https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
	},
	"XContentTypeOptionsHeaderMissing": {
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
		"https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
	},
	"StrictTransportSecurityHeaderNotSet": {
		"https://portswigger.net/web-security/host-header",
		"https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
	},
	"XFrameOptionsHeaderNotSet": {
		"https://portswigger.net/web-security/clickjacking",
		"https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
	},

	// Cookies
	"CookieWithoutSameSiteAttribute": {
		"https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesite",
		"https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
	},
	"CookieWithoutSecureFlag": {
		"https://owasp.org/www-community/controls/SecureCookieAttribute",
		"https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#secure",
	},
	"CookieWithoutHttponlyFlag": {
		"https://owasp.org/www-community/HttpOnly",
		"https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#httponly",
	},

	// Information disclosure
	"ServerLeaksVersionInformationViaServerHTTPResponseHeaderField": {
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
		"https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
	},
	"InformationDisclosureDebugErrors": {
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/",
		"https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
	},
	"InformationDisclosureSensitiveInformation": {
		"https://portswigger.net/web-security/information-disclosure",
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/",
	},

	// Subresource & third-party JS
	"SubResourceIntegrityAttributeMissing": {
		"https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity",
		"https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html",
	},
	"CrossDomainJavaScriptSourceFileInclusion": {
		"https://portswigger.net/web-security/cors",
		"https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
	},

	// Path traversal / file inclusion
	"PathTraversal": {
		"https://portswigger.net/web-security/file-path-traversal",
		"https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
		"https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
	},
	"RemoteFileInclusion": {
		"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.1-Testing_for_Local_File_Inclusion",
		"https://owasp.org/Top10/2025/A05_2025-Injection/",
	},

	// Access control
	"InsecureDirectObjectReference": {
		"https://portswigger.net/web-security/access-control/idor",
		"https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/",
		"https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
	},

	// SSRF
	"ServerSideRequestForgery": {
		"https://portswigger.net/web-security/ssrf",
		"https://owasp.org/Top10/2025/A10_2025-Server-Side_Request_Forgery/",
		"https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
	},

	// Open redirect
	"ExternalRedirect": {
		"https://portswigger.net/kb/issues/00500100_open-redirection-reflected",
		"https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
	},
	"OpenRedirect": {
		"https://portswigger.net/kb/issues/00500100_open-redirection-reflected",
		"https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
	},

	// Auth / session
	"BrokenAuthentication": {
		"https://portswigger.net/web-security/authentication",
		"https://owasp.org/Top10/2025/A07_2025-Identification_and_Authentication_Failures/",
		"https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
	},
	"WeakAuthentication": {
		"https://portswigger.net/web-security/authentication",
		"https://owasp.org/Top10/2025/A07_2025-Identification_and_Authentication_Failures/",
		"https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
	},

	// CORS
	"CrossOriginResourceSharingMisconfiguration": {
		"https://portswigger.net/web-security/cors",
		"https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
		"https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
	},

	// Cryptography
	"WeakCryptographySSLTLS": {
		"https://portswigger.net/web-security/tls",
		"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
	},
}

// lookupReferences returns the reference URLs for the given PascalCase rule name.
// Returns nil if no mapping is found.
func lookupReferences(ruleName string) []string {
	return vulnReferences[ruleName]
}
