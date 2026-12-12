"""Parameter names of common C library, POSIX and Windows API functions.

The list holds only interface facts written for this plugin: function names,
parameter types and the parameter names of the public documentation (the Linux
man-pages project for the C library and POSIX, the Linux Standard Base for
glibc's ``__*_chk`` functions, the Microsoft Win32 and Windows Driver Kit
reference for the Windows API).  No header file and no documentation text is
copied.  The two undocumented loader functions ``LdrGetProcedureAddress`` and
``GetProcAddressForCaller`` use the parameter names of the documented
``GetProcAddress`` and plain descriptive words.  Windows functions are listed
under their ``W`` name; lookups also find the ``A`` variant.  A ``-> name``
annotation gives the name used for a variable that receives the return value;
``-> =param`` says that the function returns that parameter (``strcpy``
returns ``dest``).  The ``-> ...`` annotations are this plugin's own.
"""

from __future__ import annotations

from .signatures import SignatureDB, parse_signatures

__all__ = ["BUILTIN_PROTOTYPES", "BUILTIN_SIGNATURES"]

BUILTIN_PROTOTYPES = r"""
/* C library: memory */
void *malloc(size_t size) -> mem;
void *calloc(size_t nmemb, size_t size) -> mem;
void *realloc(void *ptr, size_t size) -> mem;
void *reallocarray(void *ptr, size_t nmemb, size_t size) -> mem;
void *aligned_alloc(size_t alignment, size_t size) -> mem;
void *memalign(size_t alignment, size_t size) -> mem;
void *valloc(size_t size) -> mem;
int posix_memalign(void **memptr, size_t alignment, size_t size);
void free(void *ptr);
void *_Znwm(size_t size) -> mem;
void *_Znam(size_t size) -> mem;
void *_Znwj(unsigned int size) -> mem;
void *_Znaj(unsigned int size) -> mem;
void _ZdlPv(void *ptr);
void _ZdaPv(void *ptr);
void *memcpy(void *dest, const void *src, size_t n) -> =dest;
void *memmove(void *dest, const void *src, size_t n) -> =dest;
void *mempcpy(void *dest, const void *src, size_t n);
void *memset(void *s, int c, size_t n) -> =s;
int memcmp(const void *s1, const void *s2, size_t n) -> cmp;
void *memchr(const void *s, int c, size_t n) -> found;
void *memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen) -> found;
void bzero(void *s, size_t n);
void explicit_bzero(void *s, size_t n);

/* C library: strings */
size_t strlen(const char *s) -> len;
size_t strnlen(const char *s, size_t maxlen) -> len;
char *strcpy(char *dest, const char *src) -> =dest;
char *strncpy(char *dest, const char *src, size_t n) -> =dest;
char *stpcpy(char *dest, const char *src);
size_t strlcpy(char *dst, const char *src, size_t size);
size_t strlcat(char *dst, const char *src, size_t size);
char *strcat(char *dest, const char *src) -> =dest;
char *strncat(char *dest, const char *src, size_t n) -> =dest;
int strcmp(const char *s1, const char *s2) -> cmp;
int strncmp(const char *s1, const char *s2, size_t n) -> cmp;
int strcasecmp(const char *s1, const char *s2) -> cmp;
int strncasecmp(const char *s1, const char *s2, size_t n) -> cmp;
int strcoll(const char *s1, const char *s2) -> cmp;
char *strchr(const char *s, int c) -> found;
char *strrchr(const char *s, int c) -> found;
char *strstr(const char *haystack, const char *needle) -> found;
char *strcasestr(const char *haystack, const char *needle) -> found;
char *strpbrk(const char *s, const char *accept) -> found;
size_t strspn(const char *s, const char *accept) -> len;
size_t strcspn(const char *s, const char *reject) -> len;
char *strtok(char *str, const char *delim) -> token;
char *strtok_r(char *str, const char *delim, char **saveptr) -> token;
char *strsep(char **stringp, const char *delim) -> token;
char *strdup(const char *s) -> copy;
char *strndup(const char *s, size_t n) -> copy;
char *strerror(int errnum) -> message;
long strtol(const char *nptr, char **endptr, int base) -> value;
unsigned long strtoul(const char *nptr, char **endptr, int base) -> value;
long long strtoll(const char *nptr, char **endptr, int base) -> value;
unsigned long long strtoull(const char *nptr, char **endptr, int base) -> value;
double strtod(const char *nptr, char **endptr) -> value;
int atoi(const char *nptr) -> value;
long atol(const char *nptr) -> value;
long long atoll(const char *nptr) -> value;
double atof(const char *nptr) -> value;
size_t wcslen(const wchar_t *s) -> len;
wchar_t *wmemcpy(wchar_t *dest, const wchar_t *src, size_t n) -> =dest;
wchar_t *wmemmove(wchar_t *dest, const wchar_t *src, size_t n) -> =dest;
int swprintf(wchar_t *wcs, size_t maxlen, const wchar_t *format, ...) -> len;
int vswprintf(wchar_t *wcs, size_t maxlen, const wchar_t *format, va_list args) -> len;
wchar_t *wcscpy(wchar_t *dest, const wchar_t *src) -> =dest;
wchar_t *wcsncpy(wchar_t *dest, const wchar_t *src, size_t n) -> =dest;
wchar_t *wcscat(wchar_t *dest, const wchar_t *src) -> =dest;
int wcscmp(const wchar_t *s1, const wchar_t *s2) -> cmp;
int wcsncmp(const wchar_t *s1, const wchar_t *s2, size_t n) -> cmp;
wchar_t *wcschr(const wchar_t *wcs, wchar_t wc) -> found;
wchar_t *wcsrchr(const wchar_t *wcs, wchar_t wc) -> found;
wchar_t *wcsstr(const wchar_t *haystack, const wchar_t *needle) -> found;
wchar_t *wcsdup(const wchar_t *s) -> copy;
size_t mbstowcs(wchar_t *dest, const char *src, size_t n) -> len;
size_t wcstombs(char *dest, const wchar_t *src, size_t n) -> len;

/* C library: standard I/O */
int printf(const char *format, ...) -> nwritten;
int fprintf(FILE *stream, const char *format, ...) -> nwritten;
int dprintf(int fd, const char *format, ...) -> nwritten;
int sprintf(char *str, const char *format, ...) -> len;
int snprintf(char *str, size_t size, const char *format, ...) -> len;
int vprintf(const char *format, va_list ap) -> nwritten;
int vfprintf(FILE *stream, const char *format, va_list ap) -> nwritten;
int vsprintf(char *str, const char *format, va_list ap) -> len;
int vsnprintf(char *str, size_t size, const char *format, va_list ap) -> len;
int asprintf(char **strp, const char *fmt, ...) -> len;
int scanf(const char *format, ...) -> nmatched;
int fscanf(FILE *stream, const char *format, ...) -> nmatched;
int sscanf(const char *str, const char *format, ...) -> nmatched;
int puts(const char *s);
int fputs(const char *s, FILE *stream);
int putchar(int c);
int fputc(int c, FILE *stream);
int putc(int c, FILE *stream);
int getchar(void) -> ch;
int fgetc(FILE *stream) -> ch;
int getc(FILE *stream) -> ch;
int ungetc(int c, FILE *stream);
char *fgets(char *s, int size, FILE *stream) -> line;
char *gets(char *s) -> line;
ssize_t getline(char **lineptr, size_t *n, FILE *stream) -> nread;
ssize_t getdelim(char **lineptr, size_t *n, int delim, FILE *stream) -> nread;
FILE *fopen(const char *pathname, const char *mode) -> fp;
FILE *fopen64(const char *pathname, const char *mode) -> fp;
FILE *fdopen(int fd, const char *mode) -> fp;
FILE *freopen(const char *pathname, const char *mode, FILE *stream) -> fp;
FILE *tmpfile(void) -> fp;
FILE *popen(const char *command, const char *type) -> fp;
int pclose(FILE *stream);
int fclose(FILE *stream);
int fflush(FILE *stream);
size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream) -> nread;
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) -> nwritten;
int fseek(FILE *stream, long offset, int whence);
long ftell(FILE *stream) -> pos;
void rewind(FILE *stream);
int feof(FILE *stream);
int ferror(FILE *stream);
int fileno(FILE *stream) -> fd;
int setvbuf(FILE *stream, char *buf, int mode, size_t size);
void perror(const char *s);
int remove(const char *pathname);
int rename(const char *oldpath, const char *newpath);

/* C library: process, environment, time */
void exit(int status);
void _exit(int status);
void abort(void);
int atexit(void (*function)(void));
int system(const char *command) -> status;
char *getenv(const char *name) -> env;
char *secure_getenv(const char *name) -> env;
int setenv(const char *name, const char *value, int overwrite);
int unsetenv(const char *name);
int putenv(char *string);
void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));
void *bsearch(const void *key, const void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *)) -> found;
int rand(void) -> rnd;
void srand(unsigned int seed);
long random(void) -> rnd;
void srandom(unsigned int seed);
time_t time(time_t *tloc) -> now;
struct tm *localtime(const time_t *timep) -> tm;
struct tm *gmtime(const time_t *timep) -> tm;
struct tm *localtime_r(const time_t *timep, struct tm *result) -> tm;
size_t strftime(char *s, size_t max, const char *format, const struct tm *tm) -> len;
int gettimeofday(struct timeval *tv, struct timezone *tz);
int clock_gettime(clockid_t clockid, struct timespec *tp);
unsigned int sleep(unsigned int seconds);
int usleep(useconds_t usec);
int nanosleep(const struct timespec *req, struct timespec *rem);

/* POSIX: files and descriptors */
int open(const char *pathname, int flags, ...) -> fd;
int open64(const char *pathname, int flags, ...) -> fd;
int openat(int dirfd, const char *pathname, int flags, ...) -> fd;
int creat(const char *pathname, mode_t mode) -> fd;
int close(int fd);
ssize_t read(int fd, void *buf, size_t count) -> nread;
ssize_t write(int fd, const void *buf, size_t count) -> nwritten;
ssize_t pread(int fd, void *buf, size_t count, off_t offset) -> nread;
ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset) -> nwritten;
ssize_t readv(int fd, const struct iovec *iov, int iovcnt) -> nread;
ssize_t writev(int fd, const struct iovec *iov, int iovcnt) -> nwritten;
off_t lseek(int fd, off_t offset, int whence) -> pos;
int dup(int oldfd) -> fd;
int dup2(int oldfd, int newfd) -> fd;
int dup3(int oldfd, int newfd, int flags) -> fd;
int pipe(int pipefd[2]);
int pipe2(int pipefd[2], int flags);
int fcntl(int fd, int cmd, ...);
int ioctl(int fd, unsigned long request, ...);
int isatty(int fd);
int fsync(int fd);
int ftruncate(int fd, off_t length);
int truncate(const char *path, off_t length);
int unlink(const char *pathname);
int unlinkat(int dirfd, const char *pathname, int flags);
int rmdir(const char *pathname);
int mkdir(const char *pathname, mode_t mode);
int chdir(const char *path);
int fchdir(int fd);
char *getcwd(char *buf, size_t size) -> cwd;
int chmod(const char *pathname, mode_t mode);
int fchmod(int fd, mode_t mode);
int chown(const char *pathname, uid_t owner, gid_t group);
int access(const char *pathname, int mode);
int stat(const char *pathname, struct stat *statbuf);
int fstat(int fd, struct stat *statbuf);
int lstat(const char *pathname, struct stat *statbuf);
ssize_t readlink(const char *pathname, char *buf, size_t bufsiz) -> len;
int symlink(const char *target, const char *linkpath);
int link(const char *oldpath, const char *newpath);
mode_t umask(mode_t mask);
DIR *opendir(const char *name) -> dir;
DIR *fdopendir(int fd) -> dir;
struct dirent *readdir(DIR *dirp) -> entry;
int closedir(DIR *dirp);
void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset) -> map;
void *mmap64(void *addr, size_t length, int prot, int flags, int fd, off64_t offset) -> map;
int munmap(void *addr, size_t length);
int mprotect(void *addr, size_t len, int prot);
int select(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, struct timeval *timeout) -> nready;
int poll(struct pollfd *fds, nfds_t nfds, int timeout) -> nready;
int epoll_create1(int flags) -> epfd;
int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout) -> nready;

/* POSIX: processes and signals */
pid_t fork(void) -> pid;
pid_t vfork(void) -> pid;
pid_t getpid(void) -> pid;
pid_t getppid(void) -> pid;
uid_t getuid(void) -> uid;
uid_t geteuid(void) -> uid;
gid_t getgid(void) -> gid;
gid_t getegid(void) -> gid;
int setuid(uid_t uid);
int setgid(gid_t gid);
pid_t setsid(void) -> sid;
pid_t wait(int *wstatus) -> pid;
pid_t waitpid(pid_t pid, int *wstatus, int options) -> pid;
int execve(const char *pathname, char *const argv[], char *const envp[]);
int execv(const char *pathname, char *const argv[]);
int execvp(const char *file, char *const argv[]);
int execl(const char *pathname, const char *arg, ...);
int execlp(const char *file, const char *arg, ...);
int kill(pid_t pid, int sig);
int raise(int sig);
sighandler_t signal(int signum, sighandler_t handler);
int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact);
unsigned int alarm(unsigned int seconds);
long ptrace(enum __ptrace_request request, pid_t pid, void *addr, void *data);
long syscall(long number, ...);
int prctl(int option, ...);
int pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start_routine)(void *), void *arg) -> err;
int pthread_join(pthread_t thread, void **retval);
int pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr);
int pthread_mutex_lock(pthread_mutex_t *mutex);
int pthread_mutex_unlock(pthread_mutex_t *mutex);
void *dlopen(const char *filename, int flags) -> handle;
void *dlsym(void *handle, const char *symbol) -> sym;
void *dlvsym(void *handle, const char *symbol, const char *version) -> sym;
int dlclose(void *handle);
char *dlerror(void) -> message;

/* POSIX: sockets */
int socket(int domain, int type, int protocol) -> sockfd;
int socketpair(int domain, int type, int protocol, int sv[2]);
int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
int listen(int sockfd, int backlog);
int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) -> connfd;
int accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen, int flags) -> connfd;
ssize_t send(int sockfd, const void *buf, size_t len, int flags) -> nsent;
ssize_t sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) -> nsent;
ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags) -> nsent;
ssize_t recv(int sockfd, void *buf, size_t len, int flags) -> nrecv;
ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) -> nrecv;
ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags) -> nrecv;
int setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen);
int getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen);
int getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
int getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
int shutdown(int sockfd, int how);
int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) -> err;
void freeaddrinfo(struct addrinfo *res);
struct hostent *gethostbyname(const char *name) -> host;
int gethostname(char *name, size_t len);
in_addr_t inet_addr(const char *cp) -> addr;
char *inet_ntoa(struct in_addr in) -> addr_str;
int inet_pton(int af, const char *src, void *dst);
const char *inet_ntop(int af, const void *src, char *dst, socklen_t size) -> addr_str;
uint16_t htons(uint16_t hostshort);
uint32_t htonl(uint32_t hostlong);
uint16_t ntohs(uint16_t netshort);
uint32_t ntohl(uint32_t netlong);

/* glibc internals (Linux Standard Base) */
int __libc_start_main(int (*main)(int, char **, char **), int argc, char **ubp_av, void (*init)(void), void (*fini)(void), void (*rtld_fini)(void), void *stack_end);
void *__memcpy_chk(void *dest, const void *src, size_t len, size_t destlen) -> =dest;
void *__memmove_chk(void *dest, const void *src, size_t len, size_t destlen) -> =dest;
void *__memset_chk(void *dest, int c, size_t len, size_t destlen) -> =dest;
char *__strcpy_chk(char *dest, const char *src, size_t destlen) -> =dest;
char *__strncpy_chk(char *s1, const char *s2, size_t n, size_t s1len) -> =s1;
char *__strcat_chk(char *dest, const char *src, size_t destlen) -> =dest;
char *__stpcpy_chk(char *dest, const char *src, size_t destlen);
int __sprintf_chk(char *str, int flag, size_t slen, const char *format, ...) -> len;
int __snprintf_chk(char *str, size_t maxlen, int flag, size_t slen, const char *format, ...) -> len;
int __vsprintf_chk(char *str, int flag, size_t slen, const char *format, va_list ap) -> len;
int __vsnprintf_chk(char *str, size_t maxlen, int flag, size_t slen, const char *format, va_list ap) -> len;
int __printf_chk(int flag, const char *format, ...) -> nwritten;
int __fprintf_chk(FILE *stream, int flag, const char *format, ...) -> nwritten;
ssize_t __read_chk(int fd, void *buf, size_t nbytes, size_t buflen) -> nread;
char *__fgets_chk(char *s, size_t size, int strsize, FILE *stream) -> line;
int *__errno_location(void) -> perrno;

/* Microsoft C runtime */
int _snprintf(char *buffer, size_t count, const char *format, ...) -> len;
int _snwprintf(wchar_t *buffer, size_t count, const wchar_t *format, ...) -> len;
int sprintf_s(char *buffer, size_t sizeOfBuffer, const char *format, ...) -> len;
int swprintf_s(wchar_t *buffer, size_t sizeOfBuffer, const wchar_t *format, ...) -> len;
errno_t strcpy_s(char *dest, rsize_t dest_size, const char *src);
errno_t strncpy_s(char *strDest, size_t numberOfElements, const char *strSource, size_t count);
errno_t strcat_s(char *strDestination, size_t numberOfElements, const char *strSource);
errno_t wcscpy_s(wchar_t *dest, rsize_t dest_size, const wchar_t *src);
errno_t wcsncpy_s(wchar_t *strDest, size_t numberOfElements, const wchar_t *strSource, size_t count);
errno_t wcscat_s(wchar_t *strDestination, size_t numberOfElements, const wchar_t *strSource);
errno_t memcpy_s(void *dest, size_t destSize, const void *src, size_t count);
errno_t memmove_s(void *dest, size_t numberOfElements, const void *src, size_t count);
int _stricmp(const char *string1, const char *string2) -> cmp;
int _strnicmp(const char *string1, const char *string2, size_t count) -> cmp;
int _wcsicmp(const wchar_t *string1, const wchar_t *string2) -> cmp;
int _wcsnicmp(const wchar_t *string1, const wchar_t *string2, size_t count) -> cmp;
FILE *_wfopen(const wchar_t *filename, const wchar_t *mode) -> fp;
FILE *_popen(const char *command, const char *mode) -> fp;
FILE *_wpopen(const wchar_t *command, const wchar_t *mode) -> fp;
int _wsystem(const wchar_t *command) -> status;
wchar_t *_wgetenv(const wchar_t *varname) -> env;
int _open(const char *filename, int oflag, ...) -> fd;
int _wopen(const wchar_t *filename, int oflag, ...) -> fd;
uintptr_t _beginthreadex(void *security, unsigned stack_size, unsigned (__stdcall *start_address)(void *), void *arglist, unsigned initflag, unsigned *thrdaddr) -> hThread;
uintptr_t _beginthread(void (__cdecl *start_address)(void *), unsigned stack_size, void *arglist) -> hThread;
int _getch(void) -> ch;
int _swprintf(wchar_t *buffer, const wchar_t *format, ...) -> len;
unsigned char *_mbscpy(unsigned char *strDestination, const unsigned char *strSource) -> =strDestination;
char *_strdup(const char *strSource) -> copy;
wchar_t *_wcsdup(const wchar_t *strSource) -> copy;
HRESULT StringCchCopyW(LPWSTR pszDest, size_t cchDest, LPCWSTR pszSrc) -> hr;
HRESULT StringCbCopyW(LPWSTR pszDest, size_t cbDest, LPCWSTR pszSrc) -> hr;
HRESULT StringCchCatW(LPWSTR pszDest, size_t cchDest, LPCWSTR pszSrc) -> hr;
HRESULT StringCbCatW(LPWSTR pszDest, size_t cbDest, LPCWSTR pszSrc) -> hr;
HRESULT StringCchPrintfW(LPWSTR pszDest, size_t cchDest, LPCWSTR pszFormat, ...) -> hr;
HRESULT StringCbPrintfW(LPWSTR pszDest, size_t cbDest, LPCWSTR pszFormat, ...) -> hr;
HRESULT StringCchLengthW(LPCWSTR psz, size_t cchMax, size_t *pcchLength) -> hr;
HRESULT StringCchCopyNW(LPWSTR pszDest, size_t cchDest, LPCWSTR pszSrc, size_t cchToCopy) -> hr;
HRESULT StringCbCopyNW(LPWSTR pszDest, size_t cbDest, LPCWSTR pszSrc, size_t cbToCopy) -> hr;
HRESULT StringCchCopyExW(LPWSTR pszDest, size_t cchDest, LPCWSTR pszSrc, LPWSTR *ppszDestEnd, size_t *pcchRemaining, DWORD dwFlags) -> hr;
HRESULT StringCbCopyExW(LPWSTR pszDest, size_t cbDest, LPCWSTR pszSrc, LPWSTR *ppszDestEnd, size_t *pcbRemaining, DWORD dwFlags) -> hr;
HRESULT StringCchPrintfExW(LPWSTR pszDest, size_t cchDest, LPWSTR *ppszDestEnd, size_t *pcchRemaining, DWORD dwFlags, LPCWSTR pszFormat, ...) -> hr;
HRESULT StringCbPrintfExW(LPWSTR pszDest, size_t cbDest, LPWSTR *ppszDestEnd, size_t *pcbRemaining, DWORD dwFlags, LPCWSTR pszFormat, ...) -> hr;

/* Windows: files */
HANDLE CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile) -> hFile;
BOOL ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped) -> ok;
BOOL WriteFile(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite, LPDWORD lpNumberOfBytesWritten, LPOVERLAPPED lpOverlapped) -> ok;
BOOL CloseHandle(HANDLE hObject);
BOOL DeleteFileW(LPCWSTR lpFileName);
BOOL CopyFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, BOOL bFailIfExists);
BOOL MoveFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName);
BOOL MoveFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, DWORD dwFlags);
DWORD GetFileSize(HANDLE hFile, LPDWORD lpFileSizeHigh) -> fileSize;
BOOL GetFileSizeEx(HANDLE hFile, PLARGE_INTEGER lpFileSize) -> ok;
DWORD SetFilePointer(HANDLE hFile, LONG lDistanceToMove, PLONG lpDistanceToMoveHigh, DWORD dwMoveMethod);
BOOL SetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDistanceToMove, PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod);
DWORD GetFileAttributesW(LPCWSTR lpFileName) -> attributes;
BOOL SetFileAttributesW(LPCWSTR lpFileName, DWORD dwFileAttributes);
BOOL CreateDirectoryW(LPCWSTR lpPathName, LPSECURITY_ATTRIBUTES lpSecurityAttributes) -> ok;
BOOL RemoveDirectoryW(LPCWSTR lpPathName);
HANDLE FindFirstFileW(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData) -> hFind;
HANDLE FindFirstFileExW(LPCWSTR lpFileName, FINDEX_INFO_LEVELS fInfoLevelId, LPVOID lpFindFileData, FINDEX_SEARCH_OPS fSearchOp, LPVOID lpSearchFilter, DWORD dwAdditionalFlags) -> hFind;
BOOL FindNextFileW(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData);
BOOL FindClose(HANDLE hFindFile);
DWORD GetTempPathW(DWORD nBufferLength, LPWSTR lpBuffer) -> len;
UINT GetTempFileNameW(LPCWSTR lpPathName, LPCWSTR lpPrefixString, UINT uUnique, LPWSTR lpTempFileName);
UINT GetSystemDirectoryW(LPWSTR lpBuffer, UINT uSize) -> len;
UINT GetWindowsDirectoryW(LPWSTR lpBuffer, UINT uSize) -> len;
DWORD GetCurrentDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer) -> len;
BOOL SetCurrentDirectoryW(LPCWSTR lpPathName);
DWORD GetFullPathNameW(LPCWSTR lpFileName, DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR *lpFilePart) -> len;
HANDLE CreateFileMappingW(HANDLE hFile, LPSECURITY_ATTRIBUTES lpFileMappingAttributes, DWORD flProtect, DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCWSTR lpName) -> hMapping;
HANDLE OpenFileMappingW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName) -> hMapping;
LPVOID MapViewOfFile(HANDLE hFileMappingObject, DWORD dwDesiredAccess, DWORD dwFileOffsetHigh, DWORD dwFileOffsetLow, SIZE_T dwNumberOfBytesToMap) -> view;
BOOL UnmapViewOfFile(LPCVOID lpBaseAddress);
BOOL CreatePipe(PHANDLE hReadPipe, PHANDLE hWritePipe, LPSECURITY_ATTRIBUTES lpPipeAttributes, DWORD nSize) -> ok;
HANDLE CreateNamedPipeW(LPCWSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode, DWORD nMaxInstances, DWORD nOutBufferSize, DWORD nInBufferSize, DWORD nDefaultTimeOut, LPSECURITY_ATTRIBUTES lpSecurityAttributes) -> hPipe;
BOOL ConnectNamedPipe(HANDLE hNamedPipe, LPOVERLAPPED lpOverlapped) -> ok;
BOOL PeekNamedPipe(HANDLE hNamedPipe, LPVOID lpBuffer, DWORD nBufferSize, LPDWORD lpBytesRead, LPDWORD lpTotalBytesAvail, LPDWORD lpBytesLeftThisMessage) -> ok;
BOOL DeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer, DWORD nInBufferSize, LPVOID lpOutBuffer, DWORD nOutBufferSize, LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped) -> ok;

/* Windows: modules, environment, system information */
HMODULE GetModuleHandleW(LPCWSTR lpModuleName) -> hModule;
BOOL GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE *phModule) -> ok;
HMODULE LoadLibraryW(LPCWSTR lpLibFileName) -> hModule;
HMODULE LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) -> hModule;
BOOL FreeLibrary(HMODULE hLibModule);
FARPROC GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
FARPROC GetProcAddressForCaller(HMODULE hModule, LPCSTR lpProcName, PVOID Caller);
DWORD GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize) -> len;
DWORD GetEnvironmentVariableW(LPCWSTR lpName, LPWSTR lpBuffer, DWORD nSize) -> len;
BOOL SetEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpValue);
DWORD ExpandEnvironmentStringsW(LPCWSTR lpSrc, LPWSTR lpDst, DWORD nSize) -> len;
LPWSTR GetCommandLineW(void) -> cmdLine;
LPWSTR *CommandLineToArgvW(LPCWSTR lpCmdLine, int *pNumArgs) -> argv;
BOOL GetComputerNameW(LPWSTR lpBuffer, LPDWORD nSize) -> ok;
BOOL GetUserNameW(LPWSTR lpBuffer, LPDWORD pcbBuffer) -> ok;
void GetSystemInfo(LPSYSTEM_INFO lpSystemInfo);
BOOL GetVersionExW(LPOSVERSIONINFOW lpVersionInformation) -> ok;
void SetLastError(DWORD dwErrCode);
BOOL QueryPerformanceCounter(LARGE_INTEGER *lpPerformanceCount);
void Sleep(DWORD dwMilliseconds);
DWORD SleepEx(DWORD dwMilliseconds, BOOL bAlertable);
BOOL IsDebuggerPresent(void) -> debuggerPresent;
BOOL CheckRemoteDebuggerPresent(HANDLE hProcess, PBOOL pbDebuggerPresent) -> ok;
void OutputDebugStringW(LPCWSTR lpOutputString);
int lstrlenW(LPCWSTR lpString) -> len;
LPWSTR lstrcpyW(LPWSTR lpString1, LPCWSTR lpString2) -> =lpString1;
LPWSTR lstrcpynW(LPWSTR lpString1, LPCWSTR lpString2, int iMaxLength) -> =lpString1;
LPWSTR lstrcatW(LPWSTR lpString1, LPCWSTR lpString2) -> =lpString1;
int lstrcmpW(LPCWSTR lpString1, LPCWSTR lpString2) -> cmp;
int lstrcmpiW(LPCWSTR lpString1, LPCWSTR lpString2) -> cmp;
int MultiByteToWideChar(UINT CodePage, DWORD dwFlags, LPCCH lpMultiByteStr, int cbMultiByte, LPWSTR lpWideCharStr, int cchWideChar) -> len;
int WideCharToMultiByte(UINT CodePage, DWORD dwFlags, LPCWCH lpWideCharStr, int cchWideChar, LPSTR lpMultiByteStr, int cbMultiByte, LPCCH lpDefaultChar, LPBOOL lpUsedDefaultChar) -> len;
int wsprintfW(LPWSTR lpOut, LPCWSTR lpFmt, ...) -> len;
int wvsprintfW(LPWSTR lpOut, LPCWSTR lpFmt, va_list arglist) -> len;

/* Windows: processes, threads, memory, synchronisation */
HANDLE CreateThread(LPSECURITY_ATTRIBUTES lpThreadAttributes, SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId) -> hThread;
HANDLE CreateRemoteThread(HANDLE hProcess, LPSECURITY_ATTRIBUTES lpThreadAttributes, SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId) -> hThread;
HANDLE OpenThread(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwThreadId) -> hThread;
DWORD ResumeThread(HANDLE hThread);
DWORD SuspendThread(HANDLE hThread);
BOOL TerminateThread(HANDLE hThread, DWORD dwExitCode);
BOOL GetThreadContext(HANDLE hThread, LPCONTEXT lpContext) -> ok;
BOOL SetThreadContext(HANDLE hThread, const CONTEXT *lpContext) -> ok;
DWORD QueueUserAPC(PAPCFUNC pfnAPC, HANDLE hThread, ULONG_PTR dwData);
HANDLE OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId) -> hProcess;
HANDLE GetCurrentProcess(void) -> hProcess;
DWORD GetCurrentProcessId(void) -> pid;
DWORD GetCurrentThreadId(void) -> tid;
BOOL TerminateProcess(HANDLE hProcess, UINT uExitCode);
void ExitProcess(UINT uExitCode);
BOOL GetExitCodeProcess(HANDLE hProcess, LPDWORD lpExitCode) -> ok;
BOOL CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine, LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation) -> ok;
UINT WinExec(LPCSTR lpCmdLine, UINT uCmdShow);
HINSTANCE ShellExecuteW(HWND hwnd, LPCWSTR lpOperation, LPCWSTR lpFile, LPCWSTR lpParameters, LPCWSTR lpDirectory, INT nShowCmd);
BOOL ShellExecuteExW(SHELLEXECUTEINFOW *pExecInfo) -> ok;
DWORD WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds) -> waitResult;
DWORD WaitForMultipleObjects(DWORD nCount, const HANDLE *lpHandles, BOOL bWaitAll, DWORD dwMilliseconds) -> waitResult;
LPVOID VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect) -> mem;
LPVOID VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect) -> mem;
BOOL VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType);
BOOL VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect) -> ok;
BOOL VirtualProtectEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect) -> ok;
SIZE_T VirtualQuery(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength);
BOOL ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T *lpNumberOfBytesRead) -> ok;
BOOL WriteProcessMemory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize, SIZE_T *lpNumberOfBytesWritten) -> ok;
HANDLE GetProcessHeap(void) -> hHeap;
HANDLE HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize) -> hHeap;
LPVOID HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes) -> mem;
LPVOID HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes) -> mem;
BOOL HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
HLOCAL LocalAlloc(UINT uFlags, SIZE_T uBytes) -> mem;
HLOCAL LocalFree(HLOCAL hMem);
HGLOBAL GlobalAlloc(UINT uFlags, SIZE_T dwBytes) -> mem;
HGLOBAL GlobalFree(HGLOBAL hMem);
void RtlMoveMemory(void *Destination, const void *Source, SIZE_T Length);
void RtlCopyMemory(void *Destination, const void *Source, SIZE_T Length);
void RtlZeroMemory(void *Destination, SIZE_T Length);
void RtlFillMemory(void *Destination, SIZE_T Length, BYTE Fill);
void RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString);
void RtlInitAnsiString(PANSI_STRING DestinationString, PCSZ SourceString);
void RtlInitString(PSTRING DestinationString, PCSZ SourceString);
BOOLEAN RtlCreateUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString);
HANDLE CreateMutexW(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCWSTR lpName) -> hMutex;
HANDLE OpenMutexW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName) -> hMutex;
BOOL ReleaseMutex(HANDLE hMutex);
HANDLE CreateEventW(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCWSTR lpName) -> hEvent;
HANDLE OpenEventW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName) -> hEvent;
BOOL SetEvent(HANDLE hEvent);
BOOL ResetEvent(HANDLE hEvent);
HANDLE CreateSemaphoreW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount, LPCWSTR lpName) -> hSemaphore;
void InitializeCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
void EnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
void LeaveCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
void DeleteCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
HANDLE CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID) -> hSnapshot;
BOOL Process32FirstW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe);
BOOL Process32NextW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe);
BOOL Module32FirstW(HANDLE hSnapshot, LPMODULEENTRY32W lpme);
BOOL Module32NextW(HANDLE hSnapshot, LPMODULEENTRY32W lpme);
BOOL Thread32First(HANDLE hSnapshot, LPTHREADENTRY32 lpte);
BOOL Thread32Next(HANDLE hSnapshot, LPTHREADENTRY32 lpte);

/* Windows: user interface */
int MessageBoxW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType) -> button;
HWND FindWindowW(LPCWSTR lpClassName, LPCWSTR lpWindowName) -> hWnd;
HWND FindWindowExW(HWND hWndParent, HWND hWndChildAfter, LPCWSTR lpszClass, LPCWSTR lpszWindow) -> hWnd;
int GetWindowTextW(HWND hWnd, LPWSTR lpString, int nMaxCount) -> len;
LRESULT SendMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
BOOL PostMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
HWND CreateWindowExW(DWORD dwExStyle, LPCWSTR lpClassName, LPCWSTR lpWindowName, DWORD dwStyle, int X, int Y, int nWidth, int nHeight, HWND hWndParent, HMENU hMenu, HINSTANCE hInstance, LPVOID lpParam) -> hWnd;
BOOL ShowWindow(HWND hWnd, int nCmdShow);
HHOOK SetWindowsHookExW(int idHook, HOOKPROC lpfn, HINSTANCE hmod, DWORD dwThreadId) -> hHook;
BOOL UnhookWindowsHookEx(HHOOK hhk);
LRESULT CallNextHookEx(HHOOK hhk, int nCode, WPARAM wParam, LPARAM lParam);
SHORT GetAsyncKeyState(int vKey) -> keyState;
SHORT GetKeyState(int nVirtKey) -> keyState;
BOOL GetMessageW(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax) -> ok;
BOOL TranslateMessage(const MSG *lpMsg);
LRESULT DispatchMessageW(const MSG *lpMsg);
HDC GetDC(HWND hWnd) -> hDC;
int ReleaseDC(HWND hWnd, HDC hDC);
HWND GetForegroundWindow(void) -> hWnd;
DWORD GetWindowThreadProcessId(HWND hWnd, LPDWORD lpdwProcessId) -> tid;
BOOL OpenClipboard(HWND hWndNewOwner);
HANDLE GetClipboardData(UINT uFormat) -> hData;

/* Windows: registry, security, services, cryptography */
LSTATUS RegOpenKeyExW(HKEY hKey, LPCWSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult) -> status;
LSTATUS RegCreateKeyExW(HKEY hKey, LPCWSTR lpSubKey, DWORD Reserved, LPWSTR lpClass, DWORD dwOptions, REGSAM samDesired, const LPSECURITY_ATTRIBUTES lpSecurityAttributes, PHKEY phkResult, LPDWORD lpdwDisposition) -> status;
LSTATUS RegQueryValueExW(HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData) -> status;
LSTATUS RegSetValueExW(HKEY hKey, LPCWSTR lpValueName, DWORD Reserved, DWORD dwType, const BYTE *lpData, DWORD cbData) -> status;
LSTATUS RegGetValueW(HKEY hkey, LPCWSTR lpSubKey, LPCWSTR lpValue, DWORD dwFlags, LPDWORD pdwType, PVOID pvData, LPDWORD pcbData) -> status;
LSTATUS RegDeleteKeyW(HKEY hKey, LPCWSTR lpSubKey) -> status;
LSTATUS RegDeleteValueW(HKEY hKey, LPCWSTR lpValueName) -> status;
LSTATUS RegEnumKeyExW(HKEY hKey, DWORD dwIndex, LPWSTR lpName, LPDWORD lpcchName, LPDWORD lpReserved, LPWSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime) -> status;
LSTATUS RegEnumValueW(HKEY hKey, DWORD dwIndex, LPWSTR lpValueName, LPDWORD lpcchValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData) -> status;
LSTATUS RegCloseKey(HKEY hKey);
BOOL OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle) -> ok;
BOOL AdjustTokenPrivileges(HANDLE TokenHandle, BOOL DisableAllPrivileges, PTOKEN_PRIVILEGES NewState, DWORD BufferLength, PTOKEN_PRIVILEGES PreviousState, PDWORD ReturnLength) -> ok;
BOOL LookupPrivilegeValueW(LPCWSTR lpSystemName, LPCWSTR lpName, PLUID lpLuid) -> ok;
SC_HANDLE OpenSCManagerW(LPCWSTR lpMachineName, LPCWSTR lpDatabaseName, DWORD dwDesiredAccess) -> hSCManager;
SC_HANDLE CreateServiceW(SC_HANDLE hSCManager, LPCWSTR lpServiceName, LPCWSTR lpDisplayName, DWORD dwDesiredAccess, DWORD dwServiceType, DWORD dwStartType, DWORD dwErrorControl, LPCWSTR lpBinaryPathName, LPCWSTR lpLoadOrderGroup, LPDWORD lpdwTagId, LPCWSTR lpDependencies, LPCWSTR lpServiceStartName, LPCWSTR lpPassword) -> hService;
SC_HANDLE OpenServiceW(SC_HANDLE hSCManager, LPCWSTR lpServiceName, DWORD dwDesiredAccess) -> hService;
BOOL StartServiceW(SC_HANDLE hService, DWORD dwNumServiceArgs, LPCWSTR *lpServiceArgVectors) -> ok;
BOOL ControlService(SC_HANDLE hService, DWORD dwControl, LPSERVICE_STATUS lpServiceStatus) -> ok;
BOOL DeleteService(SC_HANDLE hService) -> ok;
BOOL CloseServiceHandle(SC_HANDLE hSCObject);
BOOL CryptAcquireContextW(HCRYPTPROV *phProv, LPCWSTR szContainer, LPCWSTR szProvider, DWORD dwProvType, DWORD dwFlags) -> ok;
BOOL CryptCreateHash(HCRYPTPROV hProv, ALG_ID Algid, HCRYPTKEY hKey, DWORD dwFlags, HCRYPTHASH *phHash) -> ok;
BOOL CryptHashData(HCRYPTHASH hHash, const BYTE *pbData, DWORD dwDataLen, DWORD dwFlags) -> ok;
BOOL CryptDeriveKey(HCRYPTPROV hProv, ALG_ID Algid, HCRYPTHASH hBaseData, DWORD dwFlags, HCRYPTKEY *phKey) -> ok;
BOOL CryptEncrypt(HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen, DWORD dwBufLen) -> ok;
BOOL CryptDecrypt(HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen) -> ok;
BOOL CryptGenRandom(HCRYPTPROV hProv, DWORD dwLen, BYTE *pbBuffer) -> ok;
BOOL CryptReleaseContext(HCRYPTPROV hProv, DWORD dwFlags);

/* Windows: networking */
int WSAStartup(WORD wVersionRequested, LPWSADATA lpWSAData) -> err;
int WSACleanup(void);
int WSAGetLastError(void) -> err;
SOCKET WSASocketW(int af, int type, int protocol, LPWSAPROTOCOL_INFOW lpProtocolInfo, GROUP g, DWORD dwFlags) -> sock;
int closesocket(SOCKET s);
int ioctlsocket(SOCKET s, long cmd, u_long *argp);
HINTERNET InternetOpenW(LPCWSTR lpszAgent, DWORD dwAccessType, LPCWSTR lpszProxy, LPCWSTR lpszProxyBypass, DWORD dwFlags) -> hInternet;
HINTERNET InternetConnectW(HINTERNET hInternet, LPCWSTR lpszServerName, INTERNET_PORT nServerPort, LPCWSTR lpszUserName, LPCWSTR lpszPassword, DWORD dwService, DWORD dwFlags, DWORD_PTR dwContext) -> hConnect;
HINTERNET InternetOpenUrlW(HINTERNET hInternet, LPCWSTR lpszUrl, LPCWSTR lpszHeaders, DWORD dwHeadersLength, DWORD dwFlags, DWORD_PTR dwContext) -> hUrl;
HINTERNET HttpOpenRequestW(HINTERNET hConnect, LPCWSTR lpszVerb, LPCWSTR lpszObjectName, LPCWSTR lpszVersion, LPCWSTR lpszReferrer, LPCWSTR *lplpszAcceptTypes, DWORD dwFlags, DWORD_PTR dwContext) -> hRequest;
BOOL HttpSendRequestW(HINTERNET hRequest, LPCWSTR lpszHeaders, DWORD dwHeadersLength, LPVOID lpOptional, DWORD dwOptionalLength) -> ok;
BOOL InternetReadFile(HINTERNET hFile, LPVOID lpBuffer, DWORD dwNumberOfBytesToRead, LPDWORD lpdwNumberOfBytesRead) -> ok;
BOOL InternetWriteFile(HINTERNET hFile, LPCVOID lpBuffer, DWORD dwNumberOfBytesToWrite, LPDWORD lpdwNumberOfBytesWritten) -> ok;
BOOL InternetCloseHandle(HINTERNET hInternet);
HRESULT URLDownloadToFileW(LPUNKNOWN pCaller, LPCWSTR szURL, LPCWSTR szFileName, DWORD dwReserved, LPBINDSTATUSCALLBACK lpfnCB) -> hr;
HINTERNET WinHttpOpen(LPCWSTR pszAgentW, DWORD dwAccessType, LPCWSTR pszProxyW, LPCWSTR pszProxyBypassW, DWORD dwFlags) -> hSession;
HINTERNET WinHttpConnect(HINTERNET hSession, LPCWSTR pswzServerName, INTERNET_PORT nServerPort, DWORD dwReserved) -> hConnect;
HINTERNET WinHttpOpenRequest(HINTERNET hConnect, LPCWSTR pwszVerb, LPCWSTR pwszObjectName, LPCWSTR pwszVersion, LPCWSTR pwszReferrer, LPCWSTR *ppwszAcceptTypes, DWORD dwFlags) -> hRequest;

/* Windows: COM, shell, native API, kernel */
HRESULT CoInitialize(LPVOID pvReserved) -> hr;
HRESULT CoInitializeEx(LPVOID pvReserved, DWORD dwCoInit) -> hr;
HRESULT CoCreateInstance(REFCLSID rclsid, LPUNKNOWN pUnkOuter, DWORD dwClsContext, REFIID riid, LPVOID *ppv) -> hr;
void CoUninitialize(void);
LPVOID CoTaskMemAlloc(SIZE_T cb) -> mem;
void CoTaskMemFree(LPVOID pv);
HRESULT SHGetFolderPathW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPWSTR pszPath) -> hr;
HRESULT SHGetKnownFolderPath(REFKNOWNFOLDERID rfid, DWORD dwFlags, HANDLE hToken, PWSTR *ppszPath) -> hr;
NTSTATUS NtQueryInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength) -> status;
NTSTATUS NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength) -> status;
NTSTATUS NtAllocateVirtualMemory(HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits, PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect) -> status;
NTSTATUS NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength) -> status;
NTSTATUS NtReadFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key) -> status;
NTSTATUS NtWriteFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key) -> status;
NTSTATUS NtClose(HANDLE Handle) -> status;
PVOID RtlAllocateHeap(PVOID HeapHandle, ULONG Flags, SIZE_T Size) -> mem;
BOOLEAN RtlFreeHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress);
PVOID ExAllocatePoolWithTag(POOL_TYPE PoolType, SIZE_T NumberOfBytes, ULONG Tag) -> mem;
PVOID ExAllocatePool2(POOL_FLAGS Flags, SIZE_T NumberOfBytes, ULONG Tag) -> mem;
void ExFreePoolWithTag(PVOID P, ULONG Tag);
NTSTATUS IoCreateDevice(PDRIVER_OBJECT DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DEVICE_TYPE DeviceType, ULONG DeviceCharacteristics, BOOLEAN Exclusive, PDEVICE_OBJECT *DeviceObject) -> status;
NTSTATUS IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName) -> status;
void IoDeleteDevice(PDEVICE_OBJECT DeviceObject);
NTSTATUS IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName) -> status;
void IofCompleteRequest(PIRP Irp, CCHAR PriorityBoost);
NTSTATUS ZwOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes) -> status;
NTSTATUS ZwClose(HANDLE Handle) -> status;
NTSTATUS PsCreateSystemThread(PHANDLE ThreadHandle, ULONG DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ProcessHandle, PCLIENT_ID ClientId, PKSTART_ROUTINE StartRoutine, PVOID StartContext) -> status;
NTSTATUS PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process) -> status;
ULONG DbgPrint(PCSTR Format, ...);
PVOID MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName);
NTSTATUS LdrGetProcedureAddress(PVOID hModule, PANSI_STRING lpProcName, ULONG Ordinal, PVOID *lpProcAddress) -> status;
NTSTATUS RtlStringCchCopyW(NTSTRSAFE_PWSTR pszDest, size_t cchDest, NTSTRSAFE_PCWSTR pszSrc) -> status;
NTSTATUS RtlStringCbCopyW(NTSTRSAFE_PWSTR pszDest, size_t cbDest, NTSTRSAFE_PCWSTR pszSrc) -> status;
NTSTATUS RtlStringCchPrintfW(NTSTRSAFE_PWSTR pszDest, size_t cchDest, NTSTRSAFE_PCWSTR pszFormat, ...) -> status;
NTSTATUS RtlStringCbPrintfW(NTSTRSAFE_PWSTR pszDest, size_t cbDest, NTSTRSAFE_PCWSTR pszFormat, ...) -> status;

/* Program and DLL entry points (used to name a function's own parameters) */
int main(int argc, char **argv, char **envp);
int wmain(int argc, wchar_t **argv, wchar_t **envp);
int WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nShowCmd);
int wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, PWSTR pCmdLine, int nCmdShow);
BOOL DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved);
BOOL DllEntryPoint(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved);
void ServiceMain(DWORD dwArgc, LPWSTR *lpszArgv);
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) -> status;
"""


def _load() -> SignatureDB:
    return parse_signatures(BUILTIN_PROTOTYPES, strict=True).database()


BUILTIN_SIGNATURES: SignatureDB = _load()
"""The built-in signature database (immutable)."""
