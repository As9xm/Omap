import time
from collections import deque

class AdaptiveTiming:
    def __init__(self, initial_delay=0.5, window_size=20):
        self.delay = initial_delay
        self.min_delay = 0.05
        self.max_delay = 3.0
        self.window_size = window_size
        
        self.response_times = deque(maxlen=window_size)
        self.success_count = 0
        self.failure_count = 0
        self.total_requests = 0
    
    def record_response(self, response_time, success=True):
        self.total_requests += 1

        if success:
            self.success_count += 1
            if response_time > 0:
                self.response_times.append(response_time)
        else:
            self.failure_count += 1

    def should_back_off(self):
        if self.total_requests < 5:
            return False

        failure_rate = self.failure_count / self.total_requests
        if failure_rate >= 0.5:
            self.delay = min(self.delay * 2.0, self.max_delay)
            return True
        return False

    def get_current_delay(self):
        if self.total_requests > 0 and self.total_requests % 10 == 0:
            self.adjust_timing()

        return self.delay
    
    def get_stats(self):
        if not self.response_times:
            return {
                'avg_response_time': 0,
                'success_rate': 0,
                'current_delay': self.delay
            }
        
        avg_rt = sum(self.response_times) / len(self.response_times)
        success_rate = self.success_count / self.total_requests if self.total_requests > 0 else 0
        
        return {
            'avg_response_time': round(avg_rt, 3),
            'success_rate': round(success_rate, 2),
            'current_delay': round(self.delay, 3),
            'total_requests': self.total_requests
        }
    
    def adjust_timing(self):
        if self.total_requests < 10:
            return self.delay
        
        success_rate = self.success_count / self.total_requests
        
        if not self.response_times:
            return self.delay
        
        avg_response = sum(self.response_times) / len(self.response_times)
        
        if success_rate < 0.7:
            self.delay = min(self.delay * 1.5, self.max_delay)
        
        elif success_rate > 0.95 and avg_response < 1.0:
            self.delay = max(self.delay * 0.8, self.min_delay)
        
        elif avg_response > 3.0:
            self.delay = min(self.delay * 1.2, self.max_delay)
        
        elif avg_response < 0.5:
            self.delay = max(self.delay * 0.9, self.min_delay)
        
        return self.delay
    
    def reset(self):
        self.response_times.clear()
        self.success_count = 0
        self.failure_count = 0
        self.total_requests = 0
