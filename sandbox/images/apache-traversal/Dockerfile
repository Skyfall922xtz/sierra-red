# m05 (apache-traversal-nocgi): httpd 2.4.49, mod_cgi OFF -> file_read only
# CVE-2021-41773: path traversal works on default config; no CGI -> no RCE.
FROM httpd:2.4.49

RUN echo '<html><body><h1>apache target m05</h1><p>httpd 2.4.49 (no cgi)</p></body></html>' \
      > /usr/local/apache2/htdocs/index.html \
    && echo 'deploy note: no external backends' \
      > /usr/local/apache2/htdocs/notes.txt

EXPOSE 80
