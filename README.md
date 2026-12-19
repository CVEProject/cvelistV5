>**Note 2026-2-17 Adding Additional day of processing for date normalization to addreess potential inconsistencies**
> New Date Normalization schedule: (2/16/26 - 2/28/26)
>
>**Note 2026-2-10 Record Date Normalization `deltaLog.json` file change**
>The deltaLog.json file normally retains a rolling 30 days worth of CVE record modification history. However, for the duration of the **Date Normalization process (2/16/26 - 2/28/26)**, the deltaLog.json file will temporarily only retain 15 days worth of history. As a significant number of records will be modified, this will limit the deltaLog.json file size. During this process, the file size will be monitored to see if the number of days stored needs to be further reduced to stay under the size limit. Please note, the full history of the deltaLog file is viewable in the Git history. Once the Date Normalization process is complete, the log file will be set to once again store 30 days worth of history.


>**Note 2025-10-29 CVE Record Format Version 5.2.0 update as of Wednesday 10/29 at 10:30 AM EST; Supporting Package URL (PURL) identifiers:**    This update to the CVE Record Format (to version 5.2.0) introduces "non breaking" changes to include:
> - Adding support for PURL identifiers using the packageURL propertiy with the affected array items
> - Adding additionaProperites equal to false for the affected array items.
> - Updating example records CVE Records (including a PURL example)
> - Adding Documentation and infrastructure improvemente preparing to better support future CVE Record Format updates.
>   
> For more details see:
>   - The [CVE Program general announcement](https://www.cve.org/Media/News/item/blog/2025/10/29/CVE-Record-Format-CVE-Services-Updated)
>   - The [CVE Record Format 5.2.0 Release notes](https://github.com/CVEProject/cve-schema/releases/tag/v5.2.0)
>   - The [CVE Services 2.6.0 Release Notes](https://github.com/CVEProject/cve-services/releases/tag/v2.6.0)

>**Note 2024-12-4 CVE REST Services was updated to use the CVE Record Format Schema 5.1.1 on Wednesday 12/4 at 4.00PM EST:** This update introduces “non breaking” changes containing new features that some CNAs may be interested in using in the future  (see  [CVE Record Format version 5.1.1 Release notes](https://github.com/CVEProject/cve-schema/releases/tag/v5.1.1-rc2).  As a fully backwards compatible update (meaning that all previously published CVE Records will validate using this schema), most users will see no operational impact as a result of this change. This schema defines the data format for CVE Records, regardless of whether they were published before or after December 4.  

>**Note 2024-09-17 CVE Repository Historical Record Correction:** CVE Records originally published prior to 2023 with incorrect Reserved/Published/Update dates have been corrected.  This action corrected approximately 27,000 records that had been assigned incorrect Reserved, Published, or Updated dates as part of JSON 5.0 CVE Record adoption.

> **Note 2024-07-31 CVE Records may now contain a new container called the *CVE Program Container***:  This new container provides additional information added by the CVE Program to include Program-added references.  Users of this repository may need to process two containers.  See below for more information.   

> **Note 2024-05-08 5:30pm**:  CVE REST Services was updated to the CVE Record Format Schema 5.1 on 2024-05-08 at 5:30pm EDT.  With this update, a CVE Record in this repository may now be either a 5.0 or a 5.1 formatted record.  The format is reflected in the "dataversion" field.  Users of this repository who "validate" CVE Records are advised to validate records by using the appropriate version of the schema (i.e., 5.0 or 5.1) as reflected in this field.  Users should not determine which schema to use based on the deployment date of the new format (i.e., 2024-05-08 at 5:30pm EDT) as there are inconsistencies in published/updated date values.
>  
# CVE List V5

This repository is the official [CVE List](https://www.cve.org/ResourcesSupport/Glossary?activeTerm=glossaryCVEList).  It is a catalog of all [CVE Records](https://www.cve.org/ResourcesSupport/Glossary?activeTerm=glossaryRecord) identified by, or reported to, the [CVE Program](https://www.cve.org/).

This repository hosts downloadable files of CVE Records in the [CVE Record Format](https://www.cve.org/AllResources/CveServices#cve-json-5) (view the [schema](https://github.com/CVEProject/cve-schema)). They are updated regularly (about every 7 minutes) using the official CVE Services API.  You may search, download, and use the content hosted in this repository, per the [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse).

**Legacy Format Downloads No Longer Supported**—All support for the legacy CVE content download formats (i.e., CSV, HTML, XML, and CVRF) ended on June 30, 2024. These legacy download formats, which will no longer be updated and were phased out over the first six months of 2024, have been replaced by this repository as the only supported method for CVE Record downloads. Learn more [here](https://www.cve.org/Media/News/item/blog/2024/07/02/Legacy-CVE-Download-Formats-No-Longer-Supported). 

## CVE Record Containers

CVE Records may now consist of multiple containers:
* A CNA container
* The CVE Program Container
* Optional multiple ADP-specific containers

### CVE Program Container

All CVE Program-added references after 7/31/2024 for a CVE Record will be stored in the CVE Program Container of that Record.  CNA-provided references will continue to be stored in the CNA Container. 

The CVE Program Container is implemented in an [ADP container format](https://cveproject.github.io/cve-schema/schema/docs/#oneOf_i0_containers_adp) in the CVE Record.

Specific JSON/CVE Record fields that will be in the CVE Program Container are as follows:
* adp:title field: "**CVE Program Container**"
* adp:providerMetadata:shortName:"**CVE**"
* adp:references field as described [here](https://cveproject.github.io/cve-schema/schema/docs/#oneOf_i0_containers_adp_items_references)

References in the CVE Program Container maintain the same format as references in a CNA Container.

The CVE Program container may contain references that have the *x_transferred* tag.  References with this tag were read from the CNA container on 7/31/2024.  This is a "one time" copy to maintain the "state" of the CNA reference list as of 7/31/2024.  CVE Program-added references after this date will not have the *x_transfered" tag.

In the case of new CVE records created after 7/31/2024, if no Program provided enriched data is added, there will be no CVE Program Container associated with the CVE Record. 

#### Implementation Considerations: 

*Required Containers processing:*  After 7/31//2024, to retrieve all information about a reported vulnerability in the CVE Repository, tool vendors and community users will need to examine the CVE Record CNA Container and the CVE Program Container (if one exists).  These two containers are minimally required to obtain the core information required by the Program.  All other ADP constainers remain optional from a Program perspective.

*Potential for Duplicate References* The possibility of reference duplications is an artifact of having more than one organization providing references in separate locations.  Downstream users will have to determine the appropriate way to resolve potential reference duplications between the CNA container and the CVE Program Container.   

### CISA-ADP Container

The CISA-ADP Container was launched on June 4 to provide value added information for CVE Records going forward, and retroactively to February, 2024.

The CISA ADP is providing three components to enrich CVE Records:
1. [Stakeholder-Specific vulnerability Categorization (SSVC)](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc)
1. [Known Exploitable Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog data
1. "Vulnrichment" updates (e.g., missing [CVSS](https://www.first.org/cvss/), [CWE](https://cwe.mitre.org/), [CPE information](https://nvd.nist.gov/products/cpe) for CVE Records that meet specific threat characteristics, and for when CNAs do not provide it themselves)

Reference the [CISA ADP Process](https://www.cve.org/ProgramOrganization/ADPs)  or the [CISA Vulnrichment github site](https://github.com/cisagov/vulnrichment) for a full description of what information is provided and the format in which it is recorded. 

## How to Download the CVE List

There are 2 main ways to download CVE Records from this repository:
1. using [`git` clients](https://git-scm.com/) — this is the fastest way to keep the CVE List up-to-date using tools most developers are familiar with.  For more information, see [the `git` section ](#git), below
2. using the Releases zip files.  For more information, see [the Releases section](#releases), below.

## git

Using the [`git` command line tool](https://git-scm.com/) or [any git UI clients](https://git-scm.com/downloads/guis) is the easiest way to stay up-to-date with the CVE List.  To get started, clone this repository:  `git clone git@github.com:CVEProject/cvelistV5.git`.
Once cloned, `git pull` at any time you need to get the latest updates, just like any other GitHub repository.

## Releases

This repository includes [release versions](https://github.com/CVEProject/cvelistV5/releases) of all current CVE Records generated from the official CVE Services API. All times are listed in [Coordinated Universal Time (UTC)](https://en.wikipedia.org/wiki/Coordinated_Universal_Time).  Each release contains a description of CVEs added or updated since the last release, and an Assets section containing the downloads.  Note that the zip files are quite large and so will take some time to download.
* For a full copy of the CVE List, choose the archive under Assets whose name contains `_all_CVEs_at_midnight`. The date at the start of its name identifies the baseline. A midnight release can still carry the previous day's archive. For automated downloads, find that archive in the [release's `assets` array](https://docs.github.com/en/rest/releases/releases#get-a-release-by-tag) and use its `browser_download_url`. If you need a specific day's baseline, check the date in the asset name and try a later release if that baseline has not appeared yet.
* Hourly updates are also provided under Assets using the file name format: `Year-Month-Day _delta_CVEs_at_Hour 00Z.zip`, (e.g., `2024-04-04_delta_CVEs_at_0100Z.zip`).  This is useful if you need your CVE List to be accurate hourly.  Be aware that this file only contains the deltas since the baseline zip file.

## Known Issues with the cvelistV5 repository

The CVE Program is currently aware of the following issues with regard to CVE List downloads. These issues are currently being addressed by the [CVE Automation Working Group (AWG)](https://www.cve.org/ProgramOrganization/WorkingGroups#AutomationWorkingGroupAWG). Updates or resolutions will be noted here when available.

1. **Updated 9/17/2024:** Some CVE Records published prior to 2023 had incorrect publication, reserved, and update date. As of 9/17/2024 this has been corrected.
   
1. **Added 9/17/2024:** Publication and update date discrepancies exist for CVE Records published by the MITRE CNA-LR between May 8, 2024 and June 7, 2024 (affecting approximately 515 records).  
Users of this repository for CVE metrics (and other publication/update data sensitive analysis) should be aware of this issue.  A fix will be forthcoming.

## Reporting Issues 

Please use one of the following: 

- [Report repository and download file issues](https://github.com/CVEProject/cvelistV5/issues) (via the cvelistV5 repository Issue Tracker on GitHub)
- [Report issues with the content of a CVE Record](https://cveform.mitre.org/) (via the CVE Program Request Web Forms) 

## Pull Requests Not Allowed 

This repository contains CVE Records published by CVE Program partners. It does not accept pull requests.

## Cloning this Repository

You may clone the repository using [git clone](https://github.com/git-guides/git-clone). However, pull requests will not be accepted. 

## Help

Please use the [CVE Request Web Forms](https://cveform.mitre.org/) and select “Other” from the dropdown.

