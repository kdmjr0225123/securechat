// chat_admin: account management.
//   chat_admin adduser USERS_DB NAME          (password read from stdin / prompt)
//   chat_admin adduser USERS_DB NAME --fast   (minimum Argon2id cost: test fixtures only)
#include <termios.h>
#include <unistd.h>

#include <iostream>
#include <string>

#include "chat/security.h"
#include "chat/user_store.h"

int main(int argc, char** argv) {
  if (argc < 4 || std::string(argv[1]) != "adduser") {
    std::cerr << "usage: chat_admin adduser USERS_DB NAME [--fast]\n";
    return 2;
  }
  bool fast = argc > 4 && std::string(argv[4]) == "--fast";
  bool tty = isatty(STDIN_FILENO);
  termios old{};
  if (tty) {
    std::cerr << "password for " << argv[3] << ": ";
    tcgetattr(STDIN_FILENO, &old);
    termios t = old;
    t.c_lflag &= static_cast<tcflag_t>(~ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &t);
  }
  std::string pw;
  std::getline(std::cin, pw);
  if (tty) tcsetattr(STDIN_FILENO, TCSANOW, &old), std::cerr << "\n";
  if (pw.size() < 8) {
    std::cerr << "password must be at least 8 characters\n";
    return 1;
  }
  try {
    chat::UserStore::add_user(argv[2], argv[3], pw, fast);
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  std::cerr << "added " << argv[3] << " (argon2id" << (fast ? ", fast test params" : "") << ")\n";
  return 0;
}
