import sys
from colorama import init, Fore, Style

init(autoreset=True)

class Logger:
    def __init__(self, verbosity=0):
        self.verbosity = verbosity
    
    def info(self, message):
        print(f"{Fore.CYAN}[*]{Style.RESET_ALL} {message}")
    
    def success(self, message):
        print(f"{Fore.GREEN}[+]{Style.RESET_ALL} {message}")
    
    def warning(self, message):
        print(f"{Fore.YELLOW}[!]{Style.RESET_ALL} {message}")
    
    def error(self, message):
        print(f"{Fore.RED}[-]{Style.RESET_ALL} {message}", file=sys.stderr)
    
    def debug(self, message):
        if self.verbosity >= 1:
            print(f"{Fore.MAGENTA}[DEBUG]{Style.RESET_ALL} {message}")
    
    def verbose(self, message):
        if self.verbosity >= 2:
            print(f"{Fore.WHITE}[VERBOSE]{Style.RESET_ALL} {message}")
