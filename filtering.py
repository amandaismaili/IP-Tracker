from parsing import return_data
from datetime import datetime
from dataclasses import dataclass, replace

@dataclass(frozen = True)
class Alert:
    ip: str
    username: str
    failure_count: int
    first_seen: datetime


def find_attackers(events_list, max_failures=5, window_seconds=120):

    events = sorted(events_list, key = lambda t: datetime.strptime(t[0] + " " + t[1], "%Y-%m-%d %H:%M:%S"))

    #where the data of all attacks is stored
    dangerous_ips = {}

    for i in range(len(events)):
        date, time, status, user, ip = events[i]
        curr_time = datetime.strptime(f"{date} {time}", "%Y-%m-%d %H:%M:%S") #datetime obj for time of the current log

        index = i - 1

        if(status != "FAILED"): continue

        #data to save if the user is being attacked
        count = 1
        earliest_seen = curr_time


        while(index >= 0):

            date2, time2, status2, user2, ip2 = events[index]
 
            last_time = datetime.strptime(f"{date2} {time2}", "%Y-%m-%d %H:%M:%S") #datetime obj for time of the log at current loop iteration

            difference = curr_time - last_time
            total_seconds = difference.total_seconds()

            if(total_seconds >= window_seconds):
                break

            elif(ip2 == ip and status2 == "FAILED" and user == user2):
                count += 1
                earliest_seen = last_time

            index -= 1

        if(count >= max_failures):
            key = (ip, user)

            if(key not in dangerous_ips):
                dangerous_ips[key] = Alert(ip, user, count, earliest_seen)
            else:
                stored = dangerous_ips[key]

                #largest count seen in one window
                if (stored.failure_count < count):
                    dangerous_ips[key] = replace(stored, failure_count=count)

    return sorted(dangerous_ips.values(), key = lambda a: (a.ip, a.username))
    #return value example [Alert(ip='408.54.100.10', username='anyasmith', failure_count=6, first_seen=datetime.datetime(2026, 12, 15, 6, 5, 1))] 


if __name__ == "__main__":
    data = return_data("auth.log")
    print(find_attackers(data))