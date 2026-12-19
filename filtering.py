from parsing import return_data
from datetime import datetime
#return_data function will return a list of tuples, where each tuple contains the data

#must sort file later
#must find a better way to save data

def find_attackers(events_list, max_failures=5, window_seconds=120):
    events = sorted(events_list, key = lambda t: datetime.strptime(t[0] + " " + t[1], "%Y-%m-%d %H:%M:%S"))
    dangerous_ips = set()
    for i in range(len(events)):
        date, time, status, user, ip = events[i]
        curr_time = datetime.strptime(f"{date} {time}", "%Y-%m-%d %H:%M:%S")

        index = i - 1

        if(status == "SUCCESS"): continue
        count = 1

        while(index >= 0):
            date2, time2, status2, user2, ip2 = events[index]
 
            last_time = datetime.strptime(f"{date2} {time2}", "%Y-%m-%d %H:%M:%S")

            difference = curr_time - last_time
            total_seconds = difference.total_seconds()

            if(total_seconds >= window_seconds):
                break

            elif(ip2 == ip and status2 == "FAILED" and user == user2):
                count += 1

                if(count >= max_failures):
                    new_list = []
                    new_list.append(ip2)
                    new_list.append(user2)
                    dangerous_ips.add(tuple(new_list))

            index -= 1

    return sorted(list(dangerous_ips))

if __name__ == "__main__":
    data = return_data("auth.log")
    print(find_attackers(data))