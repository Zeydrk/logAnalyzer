# first time practicing log analyzing
import re
from collections import Counter
import json

# first step is importing the sample_auth.log file in analyzer.py
sampleLog = "sample_auth.log"

listContainer = []
# second step is extracting all the needed information
# Regex Filter
timeStampFilter = r"Dec 21.\d+[:]\d+[:]\d+"
ipFilter = r"\d+[.]\d+[.]\d+[.]\d+"
eventFilter = r"(Failed password|Accepted password|sudo|Accepted|Failed).+"
failedFilter = r"Failed.+"
# Depends on the business rules, so regex filter would change eg. spaces or smth
failedUserFilter = r"invalid user?([a-zA-Z0-9.-_]+).+"

with open(sampleLog, "r") as logs:
    # Actual Finding
    for i,log in enumerate(logs):
        currentLog = log.rstrip("\n")

        timeStampContainer = re.search(timeStampFilter, currentLog)
        if timeStampContainer:
            timeStamp = timeStampContainer.group()
        else:
            timeStamp = "None"

        ipFilterContainer = re.search(ipFilter, currentLog)
        if ipFilterContainer:
            ip = ipFilterContainer.group()
        else:
            ip = "None"

        eventFilterContainer = re.search(eventFilter, currentLog)
        if eventFilterContainer:
            event = eventFilterContainer.group()
        else:
            event = "None"
        
        tempDict = {
            "Line" : i + 1,
            "Timestamp": timeStamp,
            "IP": ip,
            "Event": event
        }

        listContainer.append(tempDict)

# Next let's count them IPs
# I think we get all the events, then we do a counter from every failed events
events = [dic["Event"] for dic in listContainer]
# For now we created a seperate failed event container to contain failed IP
failedIpTempContainer = []
attackRecordContainer = []

# First Detector, Brute Force (MITRE T1110) Flag any IP with >= 5 failed logins.
# How about this is our algorithm already for counting the IPs?
for currentEvent in events:
    if re.search(failedFilter,currentEvent):
        if re.search(ipFilter, currentEvent):
            currentIp = re.search(ipFilter, currentEvent).group()
            failedIpTempContainer.append(currentIp)
failedIpCount = Counter(failedIpTempContainer)

for key,value in failedIpCount.items():
    if value >= 5:
        # print(f"Brute Force (MITRE T1110) IP:{key}")
        sourceIp = key
        count = value
        alertType = "Brute Force"
        mitreId = "MITRE T1110"
        details = f"{sourceIp} tries to access the system {count} times!"

        alertDict = {
            "source_ip": sourceIp,
            "alert_type": alertType,
            "mitre_id": mitreId,
            "count": count,
            "details": details
        }
        attackRecordContainer.append(alertDict)
failedIpTempContainer = []

# Second Detector, User Enumeration: Flag an IP trying >= 3 different invalid usernames
for currentEvent in events:
    if re.search(failedUserFilter,currentEvent):
        if re.search(ipFilter, currentEvent):
            currentIp = re.search(ipFilter, currentEvent).group()
            failedIpTempContainer.append(currentIp)
failedUserIpCount = Counter(failedIpTempContainer)

for key, value in failedUserIpCount.items():
    if value >= 3:
        sourceIp = key
        count = value
        alertType = "User Enumeration"
        mitreId = ""
        details = f"{sourceIp} tries to use different username {count} times!"
        
        alertDict = {
            "source_ip": sourceIp,
            "alert_type": alertType,
            "mitre_id": mitreId,
            "count": count,
            "details": details
        }
        attackRecordContainer.append(alertDict)

# Now we convert it into json file
jsonText = json.dumps(attackRecordContainer, indent=2)
print(jsonText)
with open("events.json", "w") as file:
    json.dump(jsonText, file)






    
    
    


