First thought Processs

# first time practicing log analyzing
import re


# first step is importing the sample_auth.log file in analyzer python file
sampleLog = "sample_auth.log"


# second step is extracting all the needed information
with open(sampleLog, "r") as logs:
    logTextContainer = logs.read()

# supposed to get all the ip addresses (try again tomorrow, problem is that it is returning numbers that are not octets, like an ip address, and that it returns time also so need to dig deeper in regex expressions)
# kinda getting now how regex works

# contains all the IP
rawIPContainer = re.findall(r"\d+[.]\d+[.]\d+[.]\d+", logTextContainer)
# Now I'll try to get all the time stamps
timeStampContainer= re.findall(r"\d+[:]\d+[:]\d+", logTextContainer)

# Now for the events, I don't know how to get the events  
# For now we can opt for something like the failed attempts
eventContainer = re.findall(r"Failed.+", logTextContainer)

# Maybe we can opt for cleaning the data first?
# let's try to clean IP
# My thought process would be list to string to list? Dunno if this is the right approach
# nevermind since list is mutable, let's just create an algorithm,
# After doing alot of things, I just wanna sho- 
# But I got the asnwer so it's fine I guess

# Cleaning IP
cleanedIPContainer = []
for i in range(len(rawIPContainer)):
    if rawIPContainer[i] not in cleanedIPContainer:
        cleanedIPContainer.append(rawIPContainer[i])

print(cleanedIPContainer)
# imma take a break for a while


Second attempt:

# first time practicing log analyzing
import re
from collections import Counter

# first step is importing the sample_auth.log file in analyzer python file
sampleLog = "sample_auth.log"

listContainer = []
# second step is extracting all the needed information
with open(sampleLog, "r") as logs:
    currentLog = logs.readline()
    filterContainer = re.search(r"(Dec 21.\d+[:]\d+[:]\d+) \w+-\w+-\w+ \w+.\d+.",currentLog)
    if filterContainer:
        timestamp = filterContainer.group()
        print(timestamp)
    

Thid attempt

import re
from collections import Counter

# first step is importing the sample_auth.log file in analyzer python file
sampleLog = "sample_auth.log"

listContainer = []
# second step is extracting all the needed information
# Regex Filter
timeStampFilter = r"Dec 21.\d+[:]\d+[:]\d+"
ipFilter = r"\d+[.]\d+[.]\d+[.]\d+"
eventFilter = r"(Failed password|Accepted password|sudo|Accepted|Failed).+"
failedFilter = r"Failed.+"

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
# For now we created a seperate failed event container to contain failed events
# failedEventContainer = []
failedEventString = ""
for currentEvent in events:
    if re.search(failedFilter,currentEvent):
        if re.search(ipFilter, currentEvent):
            # failedEventContainer.append(currentEvent)
            failedEventString += currentEvent + "\n"  

# Welp findAll need it to be string
# wait let's try not converting it again to list but straight to string
# failedEventString = "\n".join(map(str, failedEventContainer))

# Then we findAll every IP that we got?
failedEventIp = re.findall(ipFilter, failedEventString)
print(failedEventIp)