from parsing import return_data
from datetime import datetime
#return_data function will return a list of tuples, where each tuple contains the data


def find_attackers(events_list, max_failures=5, window_seconds=120):

    events = sorted(events_list, key = lambda t: datetime.strptime(t[0] + " " + t[1], "%Y-%m-%d %H:%M:%S"))

    #where the data of all attacks is stored
    dangerous_ips = {}

    for i in range(len(events)):
        date, time, status, user, ip = events[i]
        curr_time = datetime.strptime(f"{date} {time}", "%Y-%m-%d %H:%M:%S")

        index = i - 1

        if(status == "SUCCESS"): continue

        #data to save if the user is being attacked
        count = 1
        earliest_time = time
        earliest_date = date


        while(index >= 0):

            date2, time2, status2, user2, ip2 = events[index]
 
            last_time = datetime.strptime(f"{date2} {time2}", "%Y-%m-%d %H:%M:%S")

            difference = curr_time - last_time
            total_seconds = difference.total_seconds()

            if(total_seconds >= window_seconds):
                break

            elif(ip2 == ip and status2 == "FAILED" and user == user2):
                count += 1
                earliest_time = time2
                earliest_date = date2

            index -= 1

        if(count >= max_failures):
            key = (ip, user)
            
            if(key not in dangerous_ips):
                dangerous_ips[key] = (count, earliest_date, earliest_time)
            else:
                stored = dangerous_ips[key]

                if (stored[0] < count):
                    new_val = (count, stored[1], stored[2])
                    dangerous_ips[key] = new_val

    return sorted(list(dangerous_ips.items()))
    #returns [((ip, username), (count, date, time))]


if __name__ == "__main__":
    data = return_data("auth.log")
    print(find_attackers(data))